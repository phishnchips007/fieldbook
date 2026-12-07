"""API safety rules, tested without a database."""

import pytest
from fastapi.testclient import TestClient

from fieldbook import api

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


def test_the_analyst_says_what_to_fix_when_no_model_key_is_set(monkeypatch, scan):
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan)
    monkeypatch.setattr(api.store, "search", lambda q, k=5: [])
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.setenv(
        "ANTHROPIC_CONFIG_DIR", "/nonexistent"
    )  # ignore any `ant auth login` profile
    r = client.post(f"/api/scans/{scan['scan_id']}/analysis", headers={"x-fieldbook-client": "web"})
    assert r.status_code == 503 and "ANTHROPIC_API_KEY" in r.json()["detail"]


def test_topology_draws_every_target_and_the_declared_dependencies(monkeypatch, scan):
    monkeypatch.setattr(api.db, "get_scan", lambda sid: scan if sid == scan["scan_id"] else None)
    body = client.get(f"/api/scans/{scan['scan_id']}/topology").json()
    ids = {n["id"] for n in body["nodes"]}
    assert {t["name"] for t in scan["targets"]} <= ids
    assert {"payments-api", "auth-service"} <= {
        e["target"] for e in body["edges"] if e["provenance"] == "declared"
    }
    assert client.get("/api/scans/nope/topology").status_code == 404
