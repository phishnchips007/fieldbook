"""Scan orchestration: every allowlisted target, bounded concurrency, live progress events."""

import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from uuid import uuid4

from fieldbook import __version__
from fieldbook.classify import classify
from fieldbook.model import Observation, now
from fieldbook.scanners import SCANNERS
from fieldbook.scope import Allowlist, ScopeError, Target, resolve_pinned

MAX_CONCURRENCY = 4  # bounded so a scan never floods the lab


def tool_versions() -> dict:
    def first_line(cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return (p.stdout or p.stderr).strip().splitlines()[0]
        except (OSError, IndexError, subprocess.TimeoutExpired):
            return None

    return {"fieldbook": __version__, "openssl": first_line(["openssl", "version"]),
            "openssh": first_line(["ssh", "-V"])}  # fmt: skip


def scan_target(t: Target, allow, ca: str) -> dict:
    audit = [{"ts": now(), "event": "scope_check", "target": t.name}]
    try:
        ip = resolve_pinned(t, allow)
    except ScopeError as e:
        audit.append({"ts": now(), "event": "refused", "target": t.name, "reason": str(e)})
        return {"target": t, "ip": None, "evidence": [], "observations": [], "audit": audit,
                "error": str(e)}  # fmt: skip
    audit.append({"ts": now(), "event": "probing", "target": t.name, "ip": ip})
    evidence, observations = SCANNERS[t.protocol](t, ip, ca)
    for o in observations:
        classify(o)
    audit.append({"ts": now(), "event": "done", "target": t.name, "probes": len(evidence)})
    return {"target": t, "ip": ip, "evidence": evidence, "observations": observations,
            "audit": audit, "error": None}  # fmt: skip


def unreachable_observations(r: dict) -> list:
    """A target refused before probing still appears, as unknown, so it is never silently missing."""
    t = r["target"]
    fns = (
        ("key_exchange", "host_key", "symmetric")
        if t.protocol == "ssh"
        else ("key_exchange", "server_auth", "cert_key", "cert_signature", "symmetric")
    )
    return [classify(Observation(
        id=f"ob-{t.name}-{f}-{i + 1}", target=t.name, protocol=t.protocol, function=f,
        algorithm=None, evidence_id="none", status="unknown", note=r["error"],
    )) for i, f in enumerate(fns)]  # fmt: skip


def new_scan_id() -> str:
    return f"scan-{now().replace(':', '').replace('-', '')[:15]}-{uuid4().hex[:6]}"


def run_scan(allow: Allowlist, ca: str, emit=None, scan_id: str | None = None) -> dict:
    """Scan every allowlisted target. `emit(kind, target, data)` receives live progress events."""
    emit = emit or (lambda *a: None)
    scan = {"scan_id": scan_id or new_scan_id(), "started_at": now(), "tools": tool_versions(),
            "targets": [], "evidence": [], "observations": [], "audit": [], "status": "complete"}  # fmt: skip
    emit("scan_started", None, {"targets": [t.name for t in allow.targets], "tools": scan["tools"]})
    pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENCY)
    futures = {pool.submit(scan_target, t, allow, ca): t for t in allow.targets}
    for t in allow.targets:
        emit("target_queued", t.name, {"protocol": t.protocol, "port": t.port})
    try:
        for f in as_completed(futures):
            r = f.result()
            t = r["target"]
            obs = r["observations"] or unreachable_observations(r)
            scan["targets"].append({**asdict(t), "ip": r["ip"], "error": r["error"]})
            scan["evidence"] += [asdict(e) for e in r["evidence"]]
            scan["observations"] += [asdict(o) for o in obs]
            scan["audit"] += r["audit"]
            classes = Counter(
                o.classification for o in obs if o.function != "key_exchange_supported"
            )
            emit("target_done", t.name, {"ip": r["ip"], "error": r["error"], "probes": len(r["evidence"]),
                                         "classes": dict(classes)})  # fmt: skip
    except KeyboardInterrupt:
        pool.shutdown(cancel_futures=True)
        scan["status"] = "cancelled"
    pool.shutdown()
    order = {
        t.name: i for i, t in enumerate(allow.targets)
    }  # keep allowlist order, not finish order
    scan["targets"].sort(key=lambda t: order[t["name"]])
    scan["finished_at"] = now()
    emit(
        "scan_finished", None, {"status": scan["status"], "observations": len(scan["observations"])}
    )
    return scan
