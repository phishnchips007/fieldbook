"""The migration lab: the gate, approvals, verification and rollback, with no lab running."""

import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from fieldbook import api, lab

client = TestClient(api.app, base_url="http://localhost")
H = {"x-fieldbook-client": "web"}
APPROVER = {"approver": "Sam (lab owner)"}


class Now:
    def __init__(self, target, args, daemon):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


@pytest.fixture
def store(monkeypatch):
    """An in-memory stand-in for the lab_changes table and the event log."""
    changes, events = {}, []
    monkeypatch.setattr(api.db, "save_change", lambda r: changes.__setitem__(r["id"], r))
    monkeypatch.setattr(api.db, "get_change", lambda i: changes.get(i))
    monkeypatch.setattr(
        api.db, "latest_change", lambda: list(changes.values())[-1] if changes else None
    )
    monkeypatch.setattr(
        api.db, "add_event", lambda sid, kind, target, data: events.append((kind, data))
    )
    monkeypatch.setattr(api.threading, "Thread", Now)
    monkeypatch.setattr(lab, "status", lambda: {"profile": "classical", "ok": True})
    monkeypatch.setenv("FIELDBOOK_LAB_CHANGES_ENABLED", "true")
    return changes, events


def test_changes_are_off_unless_enabled(store, monkeypatch):
    monkeypatch.setenv("FIELDBOOK_LAB_CHANGES_ENABLED", "false")
    assert client.post("/api/lab/changes", headers=H).status_code == 403
    assert client.post("/api/lab/changes/x/approve", headers=H, json=APPROVER).status_code == 403
    assert client.get("/api/lab").json()["enabled"] is False


def test_approval_needs_a_pending_proposal(store):
    changes, _ = store
    assert (
        client.post("/api/lab/changes/change-nope/approve", headers=H, json=APPROVER).status_code
        == 404
    )
    changes["c1"] = {"id": "c1", "state": "applied"}
    r = client.post("/api/lab/changes/c1/approve", headers=H, json=APPROVER)
    assert r.status_code == 409 and "not proposed" in r.json()["detail"]


def test_an_approver_must_be_named(store):
    proposal = client.post("/api/lab/changes", headers=H).json()
    for body in ({}, {"approver": ""}, {"approver": "x" * 81}):
        assert (
            client.post(
                f"/api/lab/changes/{proposal['id']}/approve", headers=H, json=body
            ).status_code
            == 422
        )


def test_proposal_is_one_fixed_change_and_approval_is_recorded(store, monkeypatch):
    changes, events = store
    p = client.post("/api/lab/changes", headers=H).json()
    assert p["state"] == "proposed" and p["lines"] == {
        "from": "ssl_ecdh_curve X25519:prime256v1;",
        "to": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
    }
    assert client.post("/api/lab/changes", headers=H).json()["id"] == p["id"]  # one open proposal
    monkeypatch.setattr(lab, "run_change", lambda c, emit: c | {"state": "applied"})
    r = client.post(f"/api/lab/changes/{p['id']}/approve", headers=H, json=APPROVER)
    assert r.status_code == 202
    assert (
        changes[p["id"]]["state"] == "applied"
        and changes[p["id"]]["approved"]["by"] == "Sam (lab owner)"
    )
    assert [k for k, _ in events] == ["lab_proposed", "lab_approved", "lab_done"]
    assert not api._lab_lock.locked()


def test_a_failure_is_recorded_and_releases_the_lock(store, monkeypatch):
    changes, events = store
    p = client.post("/api/lab/changes", headers=H).json()

    def boom(c, emit):
        raise lab.LabError("payments-api refused the change: nginx -t failed")

    monkeypatch.setattr(lab, "run_change", boom)
    client.post(f"/api/lab/changes/{p['id']}/approve", headers=H, json=APPROVER)
    assert changes[p["id"]]["state"] == "failed" and "nginx -t" in changes[p["id"]]["error"]
    assert events[-1] == (
        "lab_failed",
        {"run_id": p["id"], "reason": "payments-api refused the change: nginx -t failed"},
    )
    assert not api._lab_lock.locked()


def test_rollback_only_from_an_applied_change(store, monkeypatch):
    changes, _ = store
    changes["c1"] = {"id": "c1", "state": "proposed", "from": "classical"}
    assert client.post("/api/lab/changes/c1/rollback", headers=H, json=APPROVER).status_code == 409
    changes["c1"]["state"] = "applied"
    monkeypatch.setattr(lab, "rollback", lambda c, emit: c | {"state": "rolled-back"})
    assert client.post("/api/lab/changes/c1/rollback", headers=H, json=APPROVER).status_code == 202
    assert (
        changes["c1"]["state"] == "rolled-back"
        and changes["c1"]["rollback"]["by"] == "Sam (lab owner)"
    )
    # The rollback has its own event stream, so following it never stops at the change's "done".
    assert {d["run_id"] for _, d in store[1]} == {"c1-rollback"}


# ---- the change itself ---------------------------------------------------------------------


def KEX(alg):
    return {
        "function": "key_exchange",
        "algorithm": alg,
        "classification": "x",
        "params": {},
    }  # noqa: E731


CERT = [
    {"function": "cert_key", "algorithm": "RSA-2048", "classification": "quantum-vulnerable", "params": {}},
    {"function": "cert_signature", "algorithm": "sha384WithRSAEncryption", "classification": "quantum-vulnerable",
     "params": {"chain": [{"subject_cn": "Fieldbook Lab Public CA", "key_algorithm": "RSA-3072",
                           "signature_algorithm": "sha384WithRSAEncryption", "issuer_cn": "root"}]}},
]  # fmt: skip
MEASURED = {"grid": [
    {"client": "OpenSSL 3.5 s_client", "version": "3.5", "group": "X25519MLKEM768"},
    {"client": "OpenSSL 3.0 s_client", "version": "3.0", "group": "X25519"},
    {"client": "curl", "version": "8", "group": None, "error": "timed out"},
]}  # fmt: skip


def fake_lab(monkeypatch, negotiated):
    applied = []
    monkeypatch.setattr(lab, "measure", lambda: MEASURED)
    monkeypatch.setattr(
        lab,
        "compare",
        lambda: {
            "rounds": [{"classical": 1.0, "hybrid": 1.1}],
            "classical": {"median_ms": 1.0},
            "hybrid": {"median_ms": 1.1},
        },
    )
    monkeypatch.setattr(
        lab, "apply", lambda p: applied.append(p) or {"line": p, "message": "reloaded"}
    )
    monkeypatch.setattr(lab, "rescan", lambda: [KEX(negotiated), *CERT])
    return applied


def test_a_verified_change_lists_what_is_still_classical(monkeypatch):
    applied = fake_lab(monkeypatch, "X25519MLKEM768")
    steps = []
    done = lab.run_change(
        {"id": "c", "from": "classical", "to": "hybrid"}, lambda k, d: steps.append(d["step"])
    )
    assert done["state"] == "applied" and applied == ["hybrid"]
    assert steps == [
        "measured_before",
        "applied",
        "rescanned",
        "verified",
        "benchmarked",
        "measured_after",
    ]
    assert done["gaps"] == [
        "Certificate key remains RSA-2048 (quantum-vulnerable).",
        "Certificate signature remains sha384WithRSAEncryption (quantum-vulnerable).",
        "The issuing CA, Fieldbook Lab Public CA, uses RSA-3072 and signs with sha384WithRSAEncryption.",
        "OpenSSL 3.0 s_client (3.0) still negotiated X25519, a classical group.",
    ]


def test_a_change_that_does_not_verify_is_rolled_back(monkeypatch):
    applied = fake_lab(monkeypatch, "X25519")
    done = lab.run_change({"id": "c", "from": "classical", "to": "hybrid"}, lambda k, d: None)
    assert done["state"] == "failed" and "negotiated X25519" in done["error"]
    assert applied == ["hybrid", "classical"] and "after" not in done


def test_a_rollback_that_still_negotiates_hybrid_is_an_error(monkeypatch):
    fake_lab(monkeypatch, "X25519MLKEM768")
    with pytest.raises(lab.LabError, match="still negotiated"):
        lab.rollback({"id": "c", "from": "classical"}, lambda k, d: None)


# ---- the controller against a stand-in for payments-api's watcher --------------------------


def watcher(folder, accept=True):
    """Does what lab/payments/watch.sh does: on a new kex.conf, report it (or refuse it)."""

    def run():
        last = (folder / "kex.conf").read_text()
        for _ in range(100):
            time.sleep(0.02)
            now = (folder / "kex.conf").read_text()
            if now != last:
                good = now if accept else last
                (folder / "kex.conf").write_text(good)
                report(folder, 2, good, accept, "reloaded" if accept else "nginx -t failed")
                return

    threading.Thread(target=run, daemon=True).start()


def report(folder, seq, text, ok, message):
    import hashlib

    (folder / "status.json").write_text(json.dumps({"seq": seq, "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "line": text.strip(), "ok": ok, "message": message, "at": "t"}))  # fmt: skip


@pytest.fixture
def control(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "CONTROL", tmp_path)
    (tmp_path / "kex.conf").write_text(lab.line("classical"))
    report(tmp_path, 1, lab.line("classical"), True, "started classical")
    return tmp_path


def test_apply_waits_for_the_watcher_to_report_the_new_line(control):
    watcher(control)
    s = lab.apply("hybrid", timeout=3)
    assert s["ok"] and lab.status()["profile"] == "hybrid"
    assert (control / "kex.conf").read_text() == lab.line("hybrid")


def test_apply_reports_a_refused_config(control):
    watcher(control, accept=False)
    with pytest.raises(lab.LabError, match="refused the change: nginx -t failed"):
        lab.apply("hybrid", timeout=3)
    assert lab.status()["profile"] == "classical"


def test_apply_gives_up_when_nothing_answers(control):
    with pytest.raises(lab.LabError, match="did not report a reload"):
        lab.apply("hybrid", timeout=0.5)


def test_apply_of_the_running_line_returns_at_once(control):
    assert lab.apply("classical", timeout=0.1)["seq"] == 1


def test_only_the_two_fixed_lines_can_be_written():
    with pytest.raises(KeyError):
        lab.line("X25519MLKEM768;\n include /etc/passwd")


def test_the_benchmark_alternates_the_lines_and_ends_on_hybrid(monkeypatch):
    applied = []
    monkeypatch.setattr(lab, "apply", lambda p: applied.append(p))
    monkeypatch.setattr(
        lab,
        "handshakes",
        lambda n: ([1.0, 2.0, 3.0] if applied[-1] == "classical" else [2.0, 3.0, 4.0], 0),
    )
    out = lab.compare(rounds=3, per_round=3)
    assert applied == ["classical", "hybrid"] * 3
    assert out["rounds"] == [{"classical": 2.0, "hybrid": 3.0}] * 3
    assert out["classical"]["succeeded"] == 9 and out["hybrid"]["median_ms"] == 3.0
