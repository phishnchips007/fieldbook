"""`qs scan`: probe every allowlisted target, classify, and write one JSON scan record."""

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from quantumshield import __version__
from quantumshield.classify import classify
from quantumshield.model import now
from quantumshield.scanners import SCANNERS
from quantumshield.scope import ScopeError, Target, load_allowlist, resolve_pinned

MAX_CONCURRENCY = 4  # bounded so a scan never floods the lab
MATRIX = ("key_exchange", "server_auth", "cert_key", "cert_signature", "host_key", "symmetric")
SHORT = {
    "quantum-vulnerable": "VULN", "hybrid-pq": "HYBRID", "pq": "PQ",
    "symmetric-review": "sym", "unknown": "UNKNOWN", "unsupported": "UNSUPP",
}  # fmt: skip


def tool_versions() -> dict:
    def first_line(cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return (p.stdout or p.stderr).strip().splitlines()[0]
        except (OSError, IndexError, subprocess.TimeoutExpired):
            return None

    return {"quantumshield": __version__, "openssl": first_line(["openssl", "version"]),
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
    from quantumshield.model import Observation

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


def run_scan(allowlist: str, ca: str, out_dir: str) -> dict:
    allow = load_allowlist(allowlist)
    scan = {"scan_id": f"scan-{now().replace(':', '').replace('-', '')[:15]}-{uuid4().hex[:6]}",
            "started_at": now(), "tools": tool_versions(), "targets": [], "evidence": [],
            "observations": [], "audit": [], "status": "complete"}  # fmt: skip
    pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENCY)
    futures = [pool.submit(scan_target, t, allow, ca) for t in allow.targets]
    try:
        results = [f.result() for f in futures]
    except KeyboardInterrupt:
        pool.shutdown(cancel_futures=True)
        results = [f.result() for f in futures if f.done() and not f.cancelled()]
        scan["status"] = "cancelled"
    pool.shutdown()
    for r in results:
        t = r["target"]
        obs = r["observations"] or unreachable_observations(r)
        scan["targets"].append({**asdict(t), "ip": r["ip"], "error": r["error"]})
        scan["evidence"] += [asdict(e) for e in r["evidence"]]
        scan["observations"] += [asdict(o) for o in obs]
        scan["audit"] += r["audit"]
    scan["finished_at"] = now()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(scan, indent=2)
    (out / f"{scan['scan_id']}.json").write_text(body)
    (out / "latest.json").write_text(body)
    return scan


def print_matrix(scan: dict) -> None:
    cells: dict[tuple[str, str], str] = {}
    for o in scan["observations"]:
        if o["function"] in MATRIX and (o["target"], o["function"]) not in cells:
            label = o["algorithm"] or o["status"]
            cells[(o["target"], o["function"])] = f"{SHORT[o['classification']]} {label}"
    w = 34
    print(f"{'target':16}" + "".join(f"{f:{w}}" for f in MATRIX))
    for t in scan["targets"]:
        row = [cells.get((t["name"], f), "-")[: w - 2] for f in MATRIX]
        print(f"{t['name']:16}" + "".join(f"{c:{w}}" for c in row))
    print(f"\n{scan['scan_id']}: {len(scan['targets'])} targets, {len(scan['evidence'])} probes, "
          f"{len(scan['observations'])} observations, status {scan['status']}")  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qs", description="QuantumShield cryptographic discovery")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan every target in the allowlist")
    s.add_argument("--allowlist", default="config/allowlist.yaml")
    s.add_argument("--ca", default="/ca/ca.crt", help="lab CA used to verify certificates")
    s.add_argument("--out", default="scans")
    args = ap.parse_args(argv)
    try:
        print_matrix(run_scan(args.allowlist, args.ca, args.out))
    except ScopeError as e:
        print(f"allowlist rejected: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
