"""Discovery eval: compare a scan with lab/expected.yaml (no model, no network).

Counts per checked field:
  correct         value and class match
  wrong           a value was observed but differs (false positive)
  missed          expected an observed value, got unknown/absent (false negative)
  unknown_ok      expected unknown/unsupported and the scan said so
  unknown_as_pass expected unknown/unsupported but the scan reported a value (the worst error)
"""

import json
import sys
from collections import Counter
from pathlib import Path

import yaml

from fieldbook.classify import UNSEEN as UNKNOWN


def evaluate(scan: dict, expected: dict) -> tuple[Counter, list[str]]:
    by = {}
    for o in scan["observations"]:
        by.setdefault((o["target"], o["function"]), []).append(o)
    counts, problems = Counter(), []
    scanned = {t["name"] for t in scan["targets"]}
    for target, fields in expected["targets"].items():
        if target not in scanned:
            counts["target_missing"] += 1
            problems.append(f"{target}: not in scan")
            continue
        for fn, exp in fields.items():
            if fn == "supported":
                got = [o["algorithm"] for o in by.get((target, "key_exchange_supported"), [])]
                ok = (
                    set(got) == set(exp["exact"])
                    if "exact" in exp
                    else set(exp["includes"]) <= set(got)
                )
                counts["correct" if ok else "wrong"] += 1
                if not ok:
                    problems.append(f"{target}.supported: expected {exp}, got {got}")
                continue
            obs = by.get((target, fn), [])
            got = obs[0] if obs else None
            got_cls = got["classification"] if got else None
            if exp["class"] in UNKNOWN:
                key = "unknown_ok" if got_cls == exp["class"] else "unknown_as_pass"
            elif got is None or got_cls in UNKNOWN:
                key = "missed"
            elif (
                got_cls == exp["class"]
                and exp.get("algorithm", got["algorithm"]) == got["algorithm"]
            ):
                key = "correct"
            else:
                key = "wrong"
            counts[key] += 1
            if key not in ("correct", "unknown_ok"):
                problems.append(
                    f"{target}.{fn}: expected {exp}, got {got and (got['algorithm'], got_cls)}"
                )
    return counts, problems


def main(path: str = "scans/latest.json") -> int:
    scan = json.loads(Path(path).read_text())
    expected = yaml.safe_load(Path("lab/expected.yaml").read_text())
    counts, problems = evaluate(scan, expected)
    total = sum(counts.values())
    good = counts["correct"] + counts["unknown_ok"]
    print(f"discovery eval on {scan['scan_id']}: {good}/{total} fields match")
    for k in ("correct", "unknown_ok", "wrong", "missed", "unknown_as_pass", "target_missing"):
        print(f"  {k:16} {counts[k]}")
    for p in problems:
        print(f"  FAIL {p}")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
