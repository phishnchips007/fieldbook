"""HTTP API. Bound to 127.0.0.1 only (see compose.yaml). There is deliberately no endpoint that
accepts a target: scans always cover exactly the allowlist file."""

import asyncio
import os
import threading
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from fieldbook import db
from fieldbook.classify import RULES
from fieldbook.model import now
from fieldbook.scan import new_scan_id, run_scan
from fieldbook.scope import load_allowlist

ALLOWLIST = os.environ.get("FIELDBOOK_ALLOWLIST", "config/allowlist.yaml")
CA = os.environ.get("FIELDBOOK_CA", "/ca/ca.crt")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
_scan_lock = threading.Lock()  # one scan at a time


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    yield


app = FastAPI(title="Fieldbook", lifespan=lifespan)


@app.middleware("http")
async def local_only(request: Request, call_next):
    # The Host check defeats DNS rebinding against this API from a malicious web page.
    # The custom header on writes defeats cross-site form posts: browsers can't send it cross-origin
    # without a CORS preflight, and this API grants no CORS.
    host = (request.headers.get("host") or "").rsplit(":", 1)[0]
    if host not in LOCAL_HOSTS:
        return JSONResponse({"detail": "this API only answers on localhost"}, status_code=403)
    if request.method not in ("GET", "HEAD") and request.headers.get("x-fieldbook-client") != "web":
        return JSONResponse({"detail": "missing X-Fieldbook-Client header"}, status_code=403)
    response = await call_next(request)
    if not request.url.path.startswith(("/api/", "/assets/")):
        response.headers["Cache-Control"] = (
            "no-cache"  # index.html must pick up new builds; assets are hashed
        )
    return response


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/allowlist")
def allowlist():
    a = load_allowlist(ALLOWLIST)
    return {"cidrs": [str(c) for c in a.cidrs], "targets": [asdict(t) for t in a.targets]}


@app.get("/api/rules")
def rules():
    return [{"id": r.id, "class": r.cls, "source": r.source, "note": r.note,
             "functions": sorted(r.functions)} for r in RULES]  # fmt: skip


def _run(scan_id: str) -> None:
    try:
        scan = run_scan(load_allowlist(ALLOWLIST), CA, scan_id=scan_id,
                        emit=lambda kind, target, data: db.add_event(scan_id, kind, target, data))  # fmt: skip
        db.save_scan(scan)
        db.add_event(scan_id, "scan_saved", None, {"status": scan["status"]})
    except Exception as e:  # noqa: BLE001 - recorded, never silently lost
        db.fail_scan(scan_id, f"{type(e).__name__}: {e}")
    finally:
        _scan_lock.release()


@app.post("/api/scans", status_code=202)
def start_scan():
    if not _scan_lock.acquire(blocking=False):
        raise HTTPException(409, "a scan is already running")
    try:
        scan_id = new_scan_id()
        db.start_scan(scan_id, now())
    except Exception:
        _scan_lock.release()
        raise
    threading.Thread(target=_run, args=(scan_id,), daemon=True).start()
    return {"scan_id": scan_id}


@app.get("/api/scans")
def scans():
    return db.list_scans()


@app.get("/api/scans/latest")
def latest():
    return db.get_scan(None) or JSONResponse({"detail": "no completed scan yet"}, status_code=404)


@app.get("/api/scans/{scan_id}")
def scan(scan_id: str):
    return db.get_scan(scan_id) or JSONResponse({"detail": "scan not found"}, status_code=404)


@app.get("/api/scans/{scan_id}/evidence/{evidence_id}")
def evidence(scan_id: str, evidence_id: str):
    return db.get_evidence(scan_id, evidence_id) or JSONResponse(
        {"detail": "evidence not found"}, status_code=404
    )


TERMINAL = {"scan_saved", "scan_failed"}


@app.get("/api/scans/{scan_id}/events")
async def events(scan_id: str, request: Request):
    """Server-Sent Events: replays everything so far, then streams new events until the scan ends."""

    async def stream():
        after, idle = int(request.headers.get("last-event-id") or 0), 0
        while not await request.is_disconnected():
            rows = await asyncio.to_thread(db.events_after, scan_id, after)
            for r in rows:
                after = r["seq"]
                yield f"id: {r['seq']}\nevent: {r['kind']}\ndata: {db.to_json(r)}\n\n"
                if r["kind"] in TERMINAL:
                    return
            idle = 0 if rows else idle + 1
            if (
                idle > 600
            ):  # ~5 minutes with nothing new: stop rather than hold the connection forever
                return
            await asyncio.sleep(0.5)

    return StreamingResponse(
        stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"}
    )


# The built web app (`make web`) is served from the same localhost origin as the API.
WEB = Path(__file__).resolve().parent.parent / "web" / "dist"
if WEB.is_dir():
    app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
