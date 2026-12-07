"""Snapshot one recorded run for the replay build (SPEC §11, D11): `make replay-data`.

Asks the real API for everything the web app reads about one survey (the scan, both plans, the
analyst runs, the map, every piece of evidence, the latest lab change, the evals and the four
exports) and writes each answer to web/public/replay/, at the path the replay build looks for
(api.ts `url()`). The data is saved exactly as recorded, with two exceptions, both listed in
replay/about.json: the lab shows as read-only, and the name typed into the lab's approval box is
replaced, because the replay is public.
"""

import argparse
import json
import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from fieldbook import api, export
from fieldbook.knowledge import store

OUT = Path("web/public/replay")
OWNER = "the project owner"


def path_for(url: str) -> Path:
    """The same mapping as api.ts `url()`."""
    ext = "" if "." in url.rsplit("/", 1)[-1].split("?")[0] else ".json"
    return OUT / (url.replace("?source=", ".").lstrip("/") + ext)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--scan", required=True, help="the survey to publish, e.g. scan-20261207T061628-3bb16e"
    )
    args = ap.parse_args(argv)
    store.load()  # the baseline plan cites the standards
    client = TestClient(api.app, base_url="http://localhost")

    def get(url: str) -> bytes:
        r = client.get(url)
        r.raise_for_status()
        return r.content

    def save(url: str, body: bytes | dict | list) -> None:
        path = path_for(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
        )

    if OUT.exists():
        shutil.rmtree(OUT)
    scan = json.loads(get(f"/api/scans/{args.scan}"))
    sid = scan["id"]
    save("/api/scans/latest", scan)
    save(f"/api/scans/{sid}", scan)
    save("/api/scans", [s for s in json.loads(get("/api/scans")) if s["id"] == sid])
    for url in ("/api/rules", "/api/evaluation/recommendation", f"/api/scans/{sid}/topology",
                f"/api/scans/{sid}/plan?source=baseline", f"/api/scans/{sid}/plan?source=analyst",
                f"/api/scans/{sid}/analyses"):  # fmt: skip
        save(url, get(url))
    for run in json.loads(get(f"/api/scans/{sid}/analyses")):
        save(f"/api/analyses/{run['run_id']}", get(f"/api/analyses/{run['run_id']}"))
    for o in scan["observations"]:
        if o["evidence_id"] == "none":  # nothing was captured (the host did not resolve)
            continue
        save(
            f"/api/scans/{sid}/evidence/{o['evidence_id']}",
            get(f"/api/scans/{sid}/evidence/{o['evidence_id']}"),
        )

    lab = json.loads(get("/api/lab"))
    change = lab["change"]
    for k in ("approved", "rollback"):
        if change and k in change:
            change[k]["by"] = OWNER
    save("/api/lab", lab | {"enabled": False, "change": change})
    for name in api.EXPORTS:
        save(f"/api/scans/{sid}/export/{name}", get(f"/api/scans/{sid}/export/{name}"))
    # The summary again, from the change as published (the API's copy carries the typed name).
    plan = json.loads(get(f"/api/scans/{sid}/plan?source=analyst"))
    shown = change if change and change.get("rescan") else None
    save(f"/api/scans/{sid}/export/summary.md", export.markdown(scan, plan, shown).encode())
    save("/about", {"scan_id": sid, "recorded_at": scan["started_at"],
                    "changes": ["The lab is shown read-only.",
                                f"The name typed into the lab's approval box is shown as '{OWNER}'."]})  # fmt: skip
    files = sum(1 for p in OUT.rglob("*") if p.is_file())
    print(f"{files} files in {OUT}, from {sid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
