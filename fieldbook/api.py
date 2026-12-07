"""HTTP API. Bound to 127.0.0.1 only (see compose.yaml). There is deliberately no endpoint that
accepts a target: scans always cover exactly the allowlist file."""

import asyncio
import functools
import json
import os
import threading
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from fieldbook import db, export, lab
from fieldbook.agents.analyst import analyse
from fieldbook.agents.baseline import baseline
from fieldbook.agents.claims import review
from fieldbook.agents.reasoner import Claude, ReasonerError, cost
from fieldbook.classify import RULES
from fieldbook.knowledge import store
from fieldbook.model import now
from fieldbook.prioritize import DEFAULT_ASSETS, load_assets, prioritize, unobserved
from fieldbook.scan import new_scan_id, run_scan
from fieldbook.scope import DEFAULT_ALLOWLIST, load_allowlist
from fieldbook.topology import topology

ALLOWLIST = os.environ.get("FIELDBOOK_ALLOWLIST", DEFAULT_ALLOWLIST)
CA = os.environ.get("FIELDBOOK_CA", "/ca/ca.crt")
ASSETS = os.environ.get("FIELDBOOK_ASSETS", DEFAULT_ASSETS)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
_scan_lock = threading.Lock()  # one scan at a time
_analysis_lock = threading.Lock()
_lab_lock = threading.Lock()  # one lab change (or rollback) at a time


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    store.load()  # standards passages, if `make knowledge` has fetched them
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
        # index.html must pick up new builds; assets are hashed.
        response.headers["Cache-Control"] = "no-cache"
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


def _plan_inputs(scan_id: str):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "scan not found")
    return s, prioritize(s, load_assets(ASSETS), ASSETS, ALLOWLIST)


@app.get("/api/scans/{scan_id}/topology")
def scan_topology(scan_id: str):
    """Services and the CAs that issued their certificates (observed), plus declared dependencies."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "scan not found")
    return topology(s, load_assets(ASSETS), ASSETS)


@app.get("/api/scans/{scan_id}/plan")
def plan(scan_id: str, source: str = "baseline"):
    """Both priority lanes and a validated report for one scan. `source=baseline` is written from
    rules and templates; `source=analyst` is the newest saved AI analyst report, if any."""
    s, items = _plan_inputs(scan_id)
    out = {"scan_id": scan_id, "items": [asdict(i) for i in items],
           "has_analysis": db.latest_analysis(scan_id) is not None}  # fmt: skip
    if source == "analyst":
        report = db.latest_analysis(scan_id)
        if not report:
            raise HTTPException(404, "no analyst report for this scan yet")
        return out | {"source": "analyst"} | report
    claims = baseline(s, items, functools.cache(store.search))  # same query per service
    passages = store.get(sorted({i for c in claims for i in c.citation_ids}))
    reviewed = review(claims, {o["id"]: o for o in s["observations"]}, passages, unobserved(items))
    return out | {"source": "baseline", "claims": reviewed, "passages": passages}


EXPORTS = {"summary.md": "text/markdown; charset=utf-8", "inventory.json": "application/json",
           "cbom.json": "application/vnd.cyclonedx+json", "evidence.zip": "application/zip"}  # fmt: skip


@app.get("/api/scans/{scan_id}/export/{name}")
def export_file(scan_id: str, name: str):
    """Reports (SPEC §11): Markdown summary, JSON inventory, CycloneDX 1.6 CBOM, evidence bundle.
    Built from the stored scan; the summary uses the AI analyst's report if there is one."""
    if name not in EXPORTS:
        raise HTTPException(404, f"no export called {name}; try one of {', '.join(EXPORTS)}")
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "scan not found")
    if name == "summary.md":
        p = plan(scan_id, "analyst" if db.latest_analysis(scan_id) else "baseline")
        latest = db.latest_change()
        body = export.markdown(s, p, latest if latest and latest.get("rescan") else None)
    elif name == "inventory.json":
        body = db.to_json(s)
    elif name == "cbom.json":
        body = export.cbom(s)
    else:
        body = export.bundle(s, db.list_evidence(scan_id))
    disposition = f'attachment; filename="fieldbook-{scan_id}-{name}"'
    return Response(body, media_type=EXPORTS[name], headers={"Content-Disposition": disposition})


@app.post("/api/scans/{scan_id}/analysis", status_code=202)
def analysis(scan_id: str):
    """Ask the AI analyst to write the report: a paid model call with the user's own key. Runs in
    the background; follow /api/analyses/{run_id}/events to watch each step."""
    s, items = _plan_inputs(scan_id)
    try:
        reasoner = Claude(timeout=300)  # the slowest recorded call took about 95 s
    except ReasonerError as e:
        raise HTTPException(503, f"the analyst could not run: {e}") from e
    if not _analysis_lock.acquire(blocking=False):  # one paid run at a time
        raise HTTPException(409, "the analyst is already running")
    run_id = f"run-{new_scan_id().removeprefix('scan-')}"
    try:
        db.add_event(scan_id, "analysis_started", None, {"run_id": run_id, "model": reasoner.model})
        threading.Thread(
            target=_analyse, args=(scan_id, run_id, s, items, reasoner), daemon=True
        ).start()
    except Exception:
        _analysis_lock.release()
        raise
    return {"run_id": run_id}


def _analyse(scan_id: str, run_id: str, s: dict, items, reasoner) -> None:
    emit = lambda kind, data: db.add_event(scan_id, kind, None, {"run_id": run_id} | data)  # noqa: E731
    try:
        started = now()
        report = analyse(s, items, functools.cache(store.search), reasoner,
                         emit=lambda step: emit("agent_step", step))  # fmt: skip
        for u in report["usage"]:
            emit("model_call", u)  # hash and size of the prompt, never the text
        db.save_analysis(
            scan_id, report | {"run_id": run_id, "started_at": started, "finished_at": now()}
        )
        emit("analysis_saved", {"cost_usd": cost(report["usage"])})
    except Exception as e:  # noqa: BLE001 - recorded and shown, never silently lost
        emit(
            "analysis_failed",
            {"reason": str(e) if isinstance(e, ReasonerError) else f"{type(e).__name__}: {e}"},
        )
    finally:
        _analysis_lock.release()


@app.get("/api/scans/{scan_id}/analyses")
def analyses(scan_id: str):
    """Saved analyst runs for this scan, newest first."""
    return [r | {"cost_usd": cost(r["usage"] or [])} for r in db.list_analyses(scan_id)]


@app.get("/api/analyses/{run_id}")
def analysis_run(run_id: str):
    """One saved run: its trace, claims and usage."""
    run = db.get_analysis(run_id)
    if not run:
        raise HTTPException(404, "no saved analyst run with that id")
    return run | {"cost_usd": cost(run["usage"])}


@app.get("/api/evaluation/recommendation")
def recommendation_eval():
    """The newest baseline-vs-analyst comparison (evals/recommendation.py --analyst)."""
    path = Path("evals/recommendation.json")
    if not path.exists():
        raise HTTPException(404, "no recommendation eval has been run")
    return json.loads(path.read_text())


# ---- migration lab (SPEC §10) -----------------------------------------------------------------


class Approval(BaseModel):
    approver: str = Field(min_length=1, max_length=80)  # recorded with the change, never inferred


@app.get("/api/lab")
def lab_state():
    """Whether changes are on, what payments-api runs right now, and the newest change."""
    return {"enabled": lab.enabled(), "target": lab.TARGET, "status": lab.status(),
            "profiles": lab.PROFILES, "change": db.latest_change()}  # fmt: skip


@app.post("/api/lab/changes", status_code=201)
def propose_change():
    """Propose the one change the lab knows: payments-api from classical to hybrid key exchange.
    Nothing is applied until a person approves it."""
    _lab_enabled()
    current = (lab.status() or {}).get("profile")
    if current != "classical":
        raise HTTPException(
            409, f"payments-api is not on the classical line (now: {current}); roll back first"
        )
    latest = db.latest_change()
    if latest and latest["state"] in ("proposed", "running"):
        return latest  # one open proposal at a time
    change = {"id": f"change-{new_scan_id().removeprefix('scan-')}", "target": lab.TARGET,
              "from": "classical", "to": "hybrid", "state": "proposed", "proposed_at": now(),
              "lines": {"from": lab.line("classical").strip(), "to": lab.line("hybrid").strip()}}  # fmt: skip
    db.save_change(change)
    db.add_event(None, "lab_proposed", lab.TARGET, {"run_id": change["id"]})
    return change


@app.post("/api/lab/changes/{change_id}/approve", status_code=202)
def approve_change(change_id: str, body: Approval):
    """A person approves a pending change: recorded, then applied and verified in the background."""
    return _lab_run(change_id, body.approver, "proposed", "approved", lab.run_change)


@app.post("/api/lab/changes/{change_id}/rollback", status_code=202)
def rollback_change(change_id: str, body: Approval):
    """Put payments-api back on its original line, and check it negotiates classically again."""
    return _lab_run(change_id, body.approver, "applied", "rollback_requested", lab.rollback)


@app.get("/api/lab/changes/{change_id}")
def lab_change(change_id: str):
    change = db.get_change(change_id)
    if not change:
        raise HTTPException(404, "no lab change with that id")
    return change


@app.get("/api/lab/changes/{change_id}/events")
async def lab_events(change_id: str, request: Request, run: str = "apply"):
    """Each step of the change (run=apply) or its rollback (run=rollback) as it happens, until it
    is done or fails. Separate streams, so following one never stops at the other's end."""
    if run not in ("apply", "rollback"):
        raise HTTPException(422, "run must be apply or rollback")
    run_id = _run_id(change_id, run)
    return _sse(
        request, lambda after: db.run_events_after(run_id, after), {"lab_done", "lab_failed"}
    )


def _run_id(change_id: str, run: str) -> str:
    return change_id if run == "apply" else f"{change_id}-rollback"


def _lab_enabled() -> None:
    if not lab.enabled():
        raise HTTPException(
            403, "lab changes are off: start with FIELDBOOK_LAB_CHANGES_ENABLED=true"
        )


def _lab_run(change_id: str, approver: str, needs: str, kind: str, work) -> dict:
    _lab_enabled()
    change = db.get_change(change_id)
    if not change:
        raise HTTPException(404, "no lab change with that id")
    if change["state"] != needs:
        raise HTTPException(409, f"this change is {change['state']}, not {needs}")
    if not _lab_lock.acquire(blocking=False):
        raise HTTPException(409, "another lab change is in progress")
    who = {"by": approver.strip(), "at": now()}
    change = (
        change
        | ({"approved": who} if needs == "proposed" else {"rollback": who})
        | {"state": "running"}
    )
    run_id = _run_id(change_id, "apply" if needs == "proposed" else "rollback")
    try:
        db.save_change(change)
        db.add_event(None, f"lab_{kind}", lab.TARGET, {"run_id": run_id} | who)
        threading.Thread(target=_lab_work, args=(change, work, run_id), daemon=True).start()
    except Exception:
        _lab_lock.release()
        raise
    return change


def _lab_work(change: dict, work, run_id: str) -> None:
    emit = lambda kind, data: db.add_event(None, kind, lab.TARGET, {"run_id": run_id} | data)  # noqa: E731
    try:
        done = work(change, emit)
        db.save_change(done)
        emit("lab_done", {"state": done["state"]})
    except Exception as e:  # noqa: BLE001 - recorded and shown, never silently lost
        reason = str(e) if isinstance(e, lab.LabError) else f"{type(e).__name__}: {e}"
        # A failed rollback leaves the change applied, so the button stays; a failed change
        # leaves whatever payments-api reports, shown on the page.
        db.save_change(
            change | {"state": "applied" if "rollback" in change else "failed", "error": reason}
        )
        emit("lab_failed", {"reason": reason})
    finally:
        _lab_lock.release()


@app.get("/api/scans/{scan_id}/events")
async def events(scan_id: str, request: Request):
    """Server-Sent Events: replays everything so far, then streams new events until the scan ends."""
    return _sse(
        request, lambda after: db.events_after(scan_id, after), {"scan_saved", "scan_failed"}
    )


@app.get("/api/analyses/{run_id}/events")
async def run_events(run_id: str, request: Request):
    """The same for one analyst run: each step as it finishes, until it is saved or fails."""
    terminal = {"analysis_saved", "analysis_failed"}
    return _sse(request, lambda after: db.run_events_after(run_id, after), terminal)


def _sse(request: Request, fetch, terminal: set[str]) -> StreamingResponse:
    async def stream():
        after, idle = int(request.headers.get("last-event-id") or 0), 0
        while not await request.is_disconnected():
            rows = await asyncio.to_thread(fetch, after)
            for r in rows:
                after = r["seq"]
                yield f"id: {r['seq']}\nevent: {r['kind']}\ndata: {db.to_json(r)}\n\n"
                if r["kind"] in terminal:
                    return
            idle = 0 if rows else idle + 1
            # ~5 minutes with nothing new: stop rather than hold the connection forever.
            if idle > 600:
                return
            await asyncio.sleep(0.5)

    return StreamingResponse(
        stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"}
    )


# The built web app (`make web`) is served from the same localhost origin as the API.
WEB = Path(__file__).resolve().parent.parent / "web" / "dist"
if WEB.is_dir():
    app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
