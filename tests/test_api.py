"""API safety rules, tested without a database."""

import pytest
from fastapi.testclient import TestClient

from fieldbook import api
from fieldbook.agents.reasoner import ReasonerError, Usage

client = TestClient(api.app, base_url="http://localhost")  # no `with`: skips the DB lifespan


def test_foreign_host_is_refused():
    # DNS rebinding: a page on evil.example re-pointed at 127.0.0.1 still sends Host: evil.example.
    r = client.get("/api/health", headers={"host": "evil.example"})
    assert r.status_code == 403


def test_write_without_client_header_is_refused():
    assert client.post("/api/scans").status_code == 403


def test_allowlist_is_read_only_view_of_config():
    body = client.get("/api/allowlist").json()
    assert body["cidrs"] == ["172.30.0.0/24"] and len(body["targets"]) == 8
    assert client.post("/api/allowlist", headers={"x-fieldbook-client": "web"}).status_code == 405


def test_only_one_scan_at_a_time(monkeypatch):
    started = []
    monkeypatch.setattr(api.db, "start_scan", lambda sid, ts: started.append(sid))
    monkeypatch.setattr(
        api.threading, "Thread", lambda **kw: type("T", (), {"start": lambda self: None})()
    )
    h = {"x-fieldbook-client": "web"}
    try:
        assert client.post("/api/scans", headers=h).status_code == 202
        assert client.post("/api/scans", headers=h).status_code == 409
        assert len(started) == 1
    finally:
        api._scan_lock.release()


def test_scan_request_cannot_name_a_target(monkeypatch):
    # Extra input is ignored: there is no parameter through which a target could enter.
    monkeypatch.setattr(api.db, "start_scan", lambda sid, ts: None)
    monkeypatch.setattr(
        api.threading, "Thread", lambda **kw: type("T", (), {"start": lambda self: None})()
    )
    try:
        r = client.post("/api/scans?target=169.254.169.254", headers={"x-fieldbook-client": "web"},
                        json={"targets": ["8.8.8.8"]})  # fmt: skip
        assert r.status_code == 202
    finally:
        api._scan_lock.release()


@pytest.mark.skipif(not api.WEB.is_dir(), reason="web not built")
def test_index_is_never_cached():
    assert client.get("/").headers["cache-control"] == "no-cache"


def test_plan_ranks_and_validates_a_stored_scan(monkeypatch, scan):
    monkeypatch.setattr(api.db, "latest_analysis", lambda sid: None)
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan if sid == scan["scan_id"] else None)
    monkeypatch.setattr(api.store, "search", lambda q, k=5: [])  # no standards loaded
    monkeypatch.setattr(api.store, "get", lambda ids: {})
    body = client.get(f"/api/scans/{scan['scan_id']}/plan").json()
    first = [i["service"] for i in body["items"] if i["lane"] == "hndl" and i["tier"] == "first"]
    assert first == ["payments-api"]
    assert body["claims"] and all(c["status"] == "accepted" for c in body["claims"])
    assert client.get("/api/scans/nope/plan").status_code == 404


class Now:
    """Runs a background thread's work immediately, so the test can read what it recorded."""

    def __init__(self, target, args, daemon):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


def test_the_analyst_says_what_to_fix_when_no_model_key_is_set(monkeypatch, scan):
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.setenv(
        "ANTHROPIC_CONFIG_DIR", "/nonexistent"
    )  # ignore any `ant auth login` profile
    r = client.post(f"/api/scans/{scan['scan_id']}/analysis", headers={"x-fieldbook-client": "web"})
    assert r.status_code == 503 and "ANTHROPIC_API_KEY" in r.json()["detail"]


class Model:
    """A stand-in model: answers with nothing, or fails like a rejected API call."""

    model = "test"

    def __init__(self, fail=False):
        self.fail = fail

    def structured(self, system, user, schema):
        if self.fail:
            raise ReasonerError("RateLimitError: slow down")
        return {"claims": []}, Usage("test", 10, 5, "h", len(user))


def _run_analyst(monkeypatch, scan, model):
    """Start a run with the background work done inline; return its id and recorded events."""
    events, saved = [], []
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan)
    monkeypatch.setattr(api.store, "search", lambda q, k=5: [])
    monkeypatch.setattr(api, "Claude", lambda **kw: model)
    monkeypatch.setattr(api.threading, "Thread", Now)
    monkeypatch.setattr(
        api.db, "add_event", lambda sid, kind, target, data: events.append((kind, data))
    )
    monkeypatch.setattr(api.db, "save_analysis", lambda sid, report: saved.append(report))
    r = client.post(f"/api/scans/{scan['scan_id']}/analysis", headers={"x-fieldbook-client": "web"})
    assert r.status_code == 202
    return r.json()["run_id"], events, saved


def test_an_analyst_run_streams_each_step_then_saves(monkeypatch, scan):
    run, events, saved = _run_analyst(monkeypatch, scan, Model())
    kinds = [k for k, _ in events]
    assert kinds[0] == "analysis_started" and kinds[-1] == "analysis_saved"
    assert [d["step"] for k, d in events if k == "agent_step"] == ["retrieve", "write", "report"]
    assert all(d["run_id"] == run for _, d in events)
    assert saved[0]["run_id"] == run and saved[0]["trace"][-1]["step"] == "report"


def test_a_failed_analyst_run_is_recorded_and_frees_the_next_one(monkeypatch, scan):
    run, events, saved = _run_analyst(monkeypatch, scan, Model(fail=True))
    assert events[-1] == ("analysis_failed", {"run_id": run, "reason": "RateLimitError: slow down"})
    assert not saved and not api._analysis_lock.locked()


def test_topology_draws_every_target_and_the_declared_dependencies(monkeypatch, scan):
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan if sid == scan["scan_id"] else None)
    body = client.get(f"/api/scans/{scan['scan_id']}/topology").json()
    ids = {n["id"] for n in body["nodes"]}
    assert {t["name"] for t in scan["targets"]} <= ids
    assert {"payments-api", "auth-service"} <= {
        e["target"] for e in body["edges"] if e["provenance"] == "declared"
    }
    assert client.get("/api/scans/nope/topology").status_code == 404
