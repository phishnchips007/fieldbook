"""`qs scan`: probe every allowlisted target, classify, and write one JSON scan record."""

import argparse
import json
import sys
from pathlib import Path

from fieldbook.model import FUNCTIONS
from fieldbook.scan import run_scan
from fieldbook.scope import DEFAULT_ALLOWLIST, ScopeError, load_allowlist

MATRIX = tuple(f for f in FUNCTIONS if f != "key_exchange_supported")
SHORT = {
    "quantum-vulnerable": "VULN", "hybrid-pq": "HYBRID", "pq": "PQ",
    "symmetric-review": "sym", "unknown": "UNKNOWN", "unsupported": "UNSUPP",
}  # fmt: skip


def write(scan: dict, out_dir: str) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(scan, indent=2)
    (out / f"{scan['scan_id']}.json").write_text(body)
    (out / "latest.json").write_text(body)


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
    ap = argparse.ArgumentParser(prog="fieldbook", description="Fieldbook cryptographic discovery")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan every target in the allowlist")
    s.add_argument("--allowlist", default=DEFAULT_ALLOWLIST)
    s.add_argument("--ca", default="/ca/ca.crt", help="lab CA used to verify certificates")
    s.add_argument("--out", default="scans")
    args = ap.parse_args(argv)
    try:
        scan = run_scan(load_allowlist(args.allowlist), args.ca)
        write(scan, args.out)
        print_matrix(scan)
    except ScopeError as e:
        print(f"allowlist rejected: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
