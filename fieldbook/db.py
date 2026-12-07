"""PostgreSQL storage: scans, targets, evidence, observations and an append-only event log."""

import json
import os

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

URL = os.environ.get(
    "FIELDBOOK_DATABASE_URL", "postgresql://fieldbook:fieldbook@localhost/fieldbook"
)

# shortcut: schema applied idempotently at startup; switch to numbered migrations once it changes after release.
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id text PRIMARY KEY,
  status text NOT NULL,                 -- running | complete | cancelled | failed
  started_at timestamptz NOT NULL,
  finished_at timestamptz,
  tools jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS targets (
  scan_id text REFERENCES scans ON DELETE CASCADE,
  name text, port int NOT NULL, protocol text NOT NULL, zone text NOT NULL,
  ip text, error text,
  PRIMARY KEY (scan_id, name)
);
CREATE TABLE IF NOT EXISTS evidence (
  scan_id text REFERENCES scans ON DELETE CASCADE,
  id text, target text NOT NULL, probe text NOT NULL, command jsonb NOT NULL,
  output text NOT NULL, sha256 text NOT NULL, started_at timestamptz NOT NULL,
  duration_ms int NOT NULL, exit_code int, error text,
  PRIMARY KEY (scan_id, id)
);
CREATE TABLE IF NOT EXISTS observations (
  scan_id text REFERENCES scans ON DELETE CASCADE,
  id text, target text NOT NULL, protocol text NOT NULL, function text NOT NULL,
  algorithm text, status text NOT NULL, params jsonb NOT NULL, note text,
  classification text NOT NULL, rule text NOT NULL, evidence_id text NOT NULL,
  PRIMARY KEY (scan_id, id)
);
CREATE TABLE IF NOT EXISTS events (
  seq bigserial PRIMARY KEY,
  scan_id text REFERENCES scans ON DELETE CASCADE,
  ts timestamptz NOT NULL DEFAULT now(),
  kind text NOT NULL, target text, data jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS events_scan ON events (scan_id, seq);
-- Standards passages (SPEC §9), searched with Postgres full-text search.
CREATE TABLE IF NOT EXISTS standards (
  id text PRIMARY KEY, doc_id text NOT NULL, title text NOT NULL, publisher text NOT NULL,
  status text NOT NULL, url text NOT NULL, section text NOT NULL, text text NOT NULL, sha256 text NOT NULL,
  tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', section || ' ' || text)) STORED
);
CREATE INDEX IF NOT EXISTS standards_tsv ON standards USING gin (tsv);
-- AI analyst reports (SPEC §8). Kept, never overwritten: the newest one per scan is shown.
CREATE TABLE IF NOT EXISTS analyses (
  id bigserial PRIMARY KEY,
  scan_id text REFERENCES scans ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  report jsonb NOT NULL
);
-- Migration lab changes (SPEC §10): proposal, approval, measurements, outcome, rollback.
CREATE TABLE IF NOT EXISTS lab_changes (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  record jsonb NOT NULL
);
"""


def connect() -> psycopg.Connection:
    return psycopg.connect(URL, row_factory=dict_row, autocommit=True)


def init() -> None:
    with connect() as c:
        c.execute(SCHEMA)
        # A scan left "running" by a restart never finishes; say so instead of showing it forever.
        c.execute(
            "UPDATE scans SET status = 'failed', finished_at = now() WHERE status = 'running'"
        )
        c.execute(
            """UPDATE lab_changes SET record = record || '{"state": "failed",
               "error": "interrupted by a restart"}' WHERE record->>'state' = 'running'"""
        )


def start_scan(scan_id: str, started_at: str) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO scans (id, status, started_at) VALUES (%s, 'running', %s)",
            (scan_id, started_at),
        )


def add_event(scan_id: str, kind: str, target: str | None, data: dict) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO events (scan_id, kind, target, data) VALUES (%s, %s, %s, %s)",
            (scan_id, kind, target, Jsonb(data)),
        )


def save_scan(scan: dict) -> None:
    """Store a finished scan in one transaction, so readers never see half a scan."""
    with connect() as c, c.transaction():
        c.execute(
            "UPDATE scans SET status = %s, finished_at = %s, tools = %s WHERE id = %s",
            (scan["status"], scan["finished_at"], Jsonb(scan["tools"]), scan["scan_id"]),
        )
        sid = scan["scan_id"]
        with c.cursor() as cur:
            cur.executemany(
                "INSERT INTO targets VALUES (%s,%s,%s,%s,%s,%s,%s)",
                [
                    (sid, t["name"], t["port"], t["protocol"], t["zone"], t["ip"], t["error"])
                    for t in scan["targets"]
                ],
            )
            cur.executemany(
                "INSERT INTO evidence VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [(sid, e["id"], e["target"], e["probe"], Jsonb(e["command"]), e["output"], e["sha256"],
                  e["started_at"], e["duration_ms"], e["exit_code"], e["error"]) for e in scan["evidence"]],
            )  # fmt: skip
            cur.executemany(
                "INSERT INTO observations VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [(sid, o["id"], o["target"], o["protocol"], o["function"], o["algorithm"], o["status"],
                  Jsonb(o["params"]), o["note"], o["classification"], o["rule"], o["evidence_id"])
                 for o in scan["observations"]],
            )  # fmt: skip


def fail_scan(scan_id: str, reason: str) -> None:
    with connect() as c:
        c.execute(
            "UPDATE scans SET status = 'failed', finished_at = now() WHERE id = %s", (scan_id,)
        )
    add_event(scan_id, "scan_failed", None, {"reason": reason})


def list_scans(limit: int = 20) -> list[dict]:
    with connect() as c:
        return c.execute(
            """SELECT s.id, s.status, s.started_at, s.finished_at,
                      (SELECT count(*) FROM targets t WHERE t.scan_id = s.id) AS targets,
                      (SELECT count(*) FROM evidence e WHERE e.scan_id = s.id) AS probes
               FROM scans s ORDER BY s.started_at DESC LIMIT %s""",
            (limit,),
        ).fetchall()


def get_scan(scan_id: str | None) -> dict | None:
    """A scan with its targets and observations (evidence bodies are fetched one at a time)."""
    with connect() as c:
        if scan_id is None:
            row = c.execute(
                "SELECT * FROM scans WHERE status IN ('complete', 'cancelled') ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        else:
            row = c.execute("SELECT * FROM scans WHERE id = %s", (scan_id,)).fetchone()
        if not row:
            return None
        sid = row["id"]
        row["targets"] = c.execute(
            "SELECT name, port, protocol, zone, ip, error FROM targets WHERE scan_id = %s ORDER BY zone DESC, name",
            (sid,),
        ).fetchall()
        row["observations"] = c.execute(
            """SELECT id, target, protocol, function, algorithm, status, params, note, classification,
                      rule, evidence_id FROM observations WHERE scan_id = %s ORDER BY target, id""",
            (sid,),
        ).fetchall()
        return row


def list_evidence(scan_id: str) -> list[dict]:
    """Every probe's record and raw output for one scan (the evidence bundle)."""
    with connect() as c:
        return c.execute(
            "SELECT * FROM evidence WHERE scan_id = %s ORDER BY id", (scan_id,)
        ).fetchall()


def get_evidence(scan_id: str, evidence_id: str) -> dict | None:
    with connect() as c:
        return c.execute(
            "SELECT * FROM evidence WHERE scan_id = %s AND id = %s", (scan_id, evidence_id)
        ).fetchone()


def events_after(scan_id: str, after: int) -> list[dict]:
    with connect() as c:
        return c.execute(
            "SELECT seq, ts, kind, target, data FROM events WHERE scan_id = %s AND seq > %s ORDER BY seq",
            (scan_id, after),
        ).fetchall()


def run_events_after(run_id: str, after: int) -> list[dict]:
    """One analyst run's events (they carry its run_id), for the live Agent activity view."""
    with connect() as c:
        return c.execute(
            """SELECT seq, ts, kind, target, data FROM events
               WHERE data->>'run_id' = %s AND seq > %s ORDER BY seq""",
            (run_id, after),
        ).fetchall()


def list_analyses(scan_id: str) -> list[dict]:
    """Saved analyst runs for a scan, newest first: the summary, not the claims."""
    with connect() as c:
        return c.execute(
            """SELECT report->>'run_id' AS run_id, created_at, report->'usage' AS usage,
                      jsonb_array_length(report->'claims') AS claims,
                      (SELECT count(*) FROM jsonb_array_elements(report->'claims') c
                        WHERE c->>'status' = 'rejected') AS rejected,
                      (report->>'repaired')::int AS repaired
               FROM analyses WHERE scan_id = %s ORDER BY id DESC""",
            (scan_id,),
        ).fetchall()


def get_analysis(run_id: str) -> dict | None:
    with connect() as c:
        row = c.execute(
            "SELECT scan_id, report FROM analyses WHERE report->>'run_id' = %s", (run_id,)
        ).fetchone()
    return row and {"scan_id": row["scan_id"]} | row["report"]


def save_analysis(scan_id: str, report: dict) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO analyses (scan_id, report) VALUES (%s, %s)", (scan_id, Jsonb(report))
        )


def latest_analysis(scan_id: str) -> dict | None:
    with connect() as c:
        row = c.execute(
            "SELECT report FROM analyses WHERE scan_id = %s ORDER BY id DESC LIMIT 1", (scan_id,)
        ).fetchone()
    return row and row["report"]


def save_change(record: dict) -> None:
    with connect() as c:
        c.execute(
            """INSERT INTO lab_changes (id, record) VALUES (%s, %s)
               ON CONFLICT (id) DO UPDATE SET record = EXCLUDED.record""",
            (record["id"], Jsonb(record)),
        )


def get_change(change_id: str) -> dict | None:
    with connect() as c:
        row = c.execute("SELECT record FROM lab_changes WHERE id = %s", (change_id,)).fetchone()
    return row and row["record"]


def latest_change() -> dict | None:
    with connect() as c:
        row = c.execute(
            "SELECT record FROM lab_changes ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    return row and row["record"]


def to_json(obj) -> str:
    return json.dumps(obj, default=str)
