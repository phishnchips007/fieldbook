"""The migration lab (SPEC §10, M5): apply one approved change to payments-api, prove it, undo it.

The only write anywhere in Fieldbook. It is off unless FIELDBOOK_LAB_CHANGES_ENABLED=true, it
runs only from a recorded human approval (api.py), and it can write exactly one file, kex.conf in
payments-api's control folder, with one of the two fixed lines in PROFILES. payments-api's own
watcher (lab/payments/watch.sh) checks that file with `nginx -t`, reloads, and reports back in
status.json. Nothing here touches Docker, so the API holds no power over the other containers.

A change: measure before -> apply -> rescan -> verify the negotiated group -> measure after ->
report what is still classical. If the rescan doesn't show the hybrid group, the change is
rolled back on its own and the run says why.
"""

import hashlib
import json
import os
import platform
import re
import socket
import ssl
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from fieldbook.model import now
from fieldbook.scan import scan_target
from fieldbook.scope import load_allowlist

TARGET = "payments-api"
PROFILES = {"classical": "X25519:prime256v1", "hybrid": "X25519MLKEM768:X25519:prime256v1"}
HYBRID_GROUP = "X25519MLKEM768"
CONTROL = Path(os.environ.get("FIELDBOOK_LAB_CONTROL", "/lab/payments-api"))
CA = os.environ.get("FIELDBOOK_CA", "/ca/ca.crt")
URL = f"https://{TARGET}/"
GET = b"GET / HTTP/1.0\r\n\r\n"
Emit = Callable[[str, dict], None]


class LabError(RuntimeError):
    """The change could not be applied or checked."""


def enabled() -> bool:
    return os.environ.get("FIELDBOOK_LAB_CHANGES_ENABLED") == "true"


def line(profile: str) -> str:
    return f"ssl_ecdh_curve {PROFILES[profile]};\n"


def status() -> dict | None:
    """What payments-api says it is running, with the profile name if it is one of ours."""
    try:
        s = json.loads((CONTROL / "status.json").read_text())
    except (OSError, ValueError):
        return None
    return s | {"profile": next((p for p in PROFILES if line(p).strip() == s["line"]), None)}


def apply(profile: str, timeout: float = 15.0) -> dict:
    """Write the profile's line and wait until payments-api reports it reloaded with it."""
    text, before = line(profile), status()
    want = hashlib.sha256(text.encode()).hexdigest()
    if before and before["ok"] and before["sha256"] == want:
        return before  # already running it: the watcher would see no change to report
    tmp = CONTROL / ".kex.tmp"
    tmp.write_text(text)
    tmp.replace(CONTROL / "kex.conf")  # a rename, so the watcher never reads half a file
    seen, deadline = before["seq"] if before else 0, time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = status()
        if s and s["seq"] > seen:
            if not s["ok"]:
                raise LabError(f"payments-api refused the change: {s['message']}")
            if s["sha256"] == want:
                return s
            seen = s["seq"]
        time.sleep(0.2)
    raise LabError(f"payments-api did not report a reload within {timeout:.0f} s")


# ---- measuring -------------------------------------------------------------------------------


def handshakes(n: int, warmup: int = 3) -> tuple[list[float], int]:
    """Full TLS handshakes with Python's ssl (OpenSSL 3.5), no session resumption, timed in
    process so the numbers are the handshake and not a program starting up. Returns the times in
    milliseconds and how many failed."""
    ctx = ssl.create_default_context(cafile=CA)
    samples, failed = [], 0
    for k in range(warmup + n):
        try:
            with (
                socket.create_connection((TARGET, 443), timeout=5) as raw,
                ctx.wrap_socket(raw, server_hostname=TARGET, do_handshake_on_connect=False) as s,
            ):
                t0 = time.perf_counter()
                s.do_handshake()
                ms = (time.perf_counter() - t0) * 1000
        except (OSError, ssl.SSLError):
            failed += k >= warmup
            continue
        if k >= warmup:
            samples.append(round(ms, 3))
    if len(samples) < 2:
        raise LabError(f"only {len(samples)} of {n} handshakes succeeded")
    return samples, failed


def summary(samples: list[float], failed: int) -> dict:
    return {"handshakes": len(samples) + failed, "succeeded": len(samples), "failed": failed,
            "median_ms": round(statistics.median(samples), 3),
            "p95_ms": round(statistics.quantiles(samples, n=100)[94], 3), "samples_ms": samples}  # fmt: skip


def compare(rounds: int = 5, per_round: int = 100) -> dict:
    """Both lines, alternating in rounds (classical, hybrid, classical, ...). The machine's speed
    drifts by about as much as the difference being measured, so a single before-then-after pair
    can even flip sign; alternating makes the drift fall on both alike. Ends on hybrid."""
    times = {p: ([], 0) for p in ("classical", "hybrid")}
    per = []
    for _ in range(rounds):
        row = {}
        for p in ("classical", "hybrid"):
            apply(p)
            s, f = handshakes(per_round)
            times[p] = (times[p][0] + s, times[p][1] + f)
            row[p] = round(statistics.median(s), 3)
        per.append(row)
    machine = {"arch": platform.machine(), "cpus": os.cpu_count(), "kernel": platform.release(),
               "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION}  # fmt: skip
    return {p: summary(*times[p]) for p in times} | {
        "rounds": per,
        "per_round": per_round,
        "machine": machine,
    }


OPENSSL30 = {"LD_LIBRARY_PATH": "/opt/openssl30/lib"}
S_CLIENT = [
    "s_client",
    "-connect",
    f"{TARGET}:443",
    "-servername",
    TARGET,
    "-CAfile",
    CA,
    "-ign_eof",
]
PY_GET = (
    "import socket, ssl, sys\n"
    "c = ssl.create_default_context(cafile=sys.argv[1])\n"
    f"s = c.wrap_socket(socket.create_connection(('{TARGET}', 443)), server_hostname='{TARGET}')\n"
    f"s.sendall({GET!r}); print(s.recv(4096).decode())"
)
# (name, library, command that makes one HTTPS GET, extra environment, command that prints the version)
CLIENTS = [
    ("OpenSSL 3.5 s_client", "OpenSSL 3.5", ["openssl", *S_CLIENT], {}, ["openssl", "version"]),
    ("OpenSSL 3.0 s_client", "OpenSSL 3.0", ["/opt/openssl30/openssl", *S_CLIENT], OPENSSL30,
     ["/opt/openssl30/openssl", "version"]),
    ("Go", "Go crypto/tls", ["goclient", URL, CA], {}, ["goclient", "-version"]),
    ("Python", "Python ssl", [sys.executable, "-c", PY_GET, CA], {},
     [sys.executable, "-c", "import ssl, sys; print('Python', sys.version.split()[0], ssl.OPENSSL_VERSION)"]),
    ("curl", "curl", ["curl", "-sS", "--cacert", CA, URL], {}, ["curl", "--version"]),
]  # fmt: skip


def _run(cmd: list[str], env: dict, stdin: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, timeout=15,
                          env={**os.environ, **env})  # fmt: skip


def grid() -> list[dict]:
    """One handshake per client. The group is the one the server reports it negotiated
    (payments-api echoes $ssl_curve), so every client is read the same way."""
    rows = []
    for name, library, cmd, env, version in CLIENTS:
        row = {"client": name, "library": library, "group": None, "error": None,
               "bytes_read": None, "bytes_written": None}  # fmt: skip
        try:
            v = _run(version, env)
            first = (v.stdout or v.stderr).decode().splitlines()[0].strip()
            # Shorter: curl lists every library it links, OpenSSL repeats itself in brackets.
            row["version"] = re.sub(r"(OpenSSL/\S+) .*| \(Library: .*\)", r"\1", first)
            r = _run(cmd, env, GET)
            out = r.stdout.decode(errors="replace")
            row["group"] = (re.search(r"^group=(\S+)", out, re.M) or [None, None])[1]
            if b := re.search(r"handshake has read (\d+) bytes and written (\d+) bytes", out):
                row["bytes_read"], row["bytes_written"] = int(b[1]), int(b[2])
            if not row["group"]:
                row["error"] = (
                    r.stderr.decode(errors="replace").strip().splitlines() or ["no reply"]
                )[-1]
        except (OSError, subprocess.TimeoutExpired) as e:
            row["error"] = f"{type(e).__name__}: {e}"
        rows.append(row)
    return rows


def measure() -> dict:
    return {"at": now(), "grid": grid()}


def rescan() -> list[dict]:
    """Probe payments-api again with the same scanner as a survey."""
    allow = load_allowlist(os.environ.get("FIELDBOOK_ALLOWLIST", "config/allowlist.yaml"))
    r = scan_target(allow.get(TARGET), allow, CA)
    if r["error"]:
        raise LabError(f"rescan failed: {r['error']}")
    return [asdict(o) for o in r["observations"]]


def negotiated(observations: list[dict]) -> str | None:
    return next((o["algorithm"] for o in observations if o["function"] == "key_exchange"), None)


def gaps(observations: list[dict], measured: dict) -> list[str]:
    """What is still classical after the change (SPEC §10: always listed)."""
    out = []
    for o in observations:
        if (
            o["function"] in ("cert_key", "cert_signature")
            and o["classification"] == "quantum-vulnerable"
        ):
            what = "Certificate key" if o["function"] == "cert_key" else "Certificate signature"
            out.append(f"{what} remains {o['algorithm']} (quantum-vulnerable).")
        for ca in (
            (o.get("params") or {}).get("chain", []) if o["function"] == "cert_signature" else []
        ):
            out.append(f"The issuing CA, {ca['subject_cn']}, uses {ca['key_algorithm']} and signs with "
                       f"{ca['signature_algorithm']}.")  # fmt: skip
    out += [f"{r['client']} ({r['version']}) still negotiated {r['group']}, a classical group."
            for r in measured["grid"] if r["group"] and r["group"] != HYBRID_GROUP]  # fmt: skip
    return out


# ---- a change, start to finish ---------------------------------------------------------------


def run_change(change: dict, emit: Emit) -> dict:
    """Carry out an approved change. Returns the finished record; every step is emitted."""

    def step(name: str, **data) -> None:
        emit("lab_step", {"step": name, "at": now()} | data)

    change = change | {"state": "running"}
    change["before"] = measure()
    step("measured_before", clients=len(change["before"]["grid"]))
    applied = apply(change["to"])
    step("applied", line=applied["line"], message=applied["message"])
    observations = rescan()
    group = negotiated(observations)
    step("rescanned", group=group)
    change["rescan"] = observations
    if group != HYBRID_GROUP:
        apply(change["from"])
        step("rolled_back", reason=f"the rescan negotiated {group}, not {HYBRID_GROUP}")
        return change | {"state": "failed", "error": f"verification failed: negotiated {group}",
                         "finished_at": now()}  # fmt: skip
    step("verified", group=group)
    change["benchmark"] = bench = compare()
    slower = sum(r["hybrid"] > r["classical"] for r in bench["rounds"])
    step("benchmarked", slower=slower, rounds=len(bench["rounds"]),
         classical_ms=bench["classical"]["median_ms"], hybrid_ms=bench["hybrid"]["median_ms"])  # fmt: skip
    change["after"] = measure()
    step("measured_after", clients=len(change["after"]["grid"]))
    return change | {
        "state": "applied",
        "gaps": gaps(observations, change["after"]),
        "finished_at": now(),
    }


def rollback(change: dict, emit: Emit) -> dict:
    """Put the original line back and check the server negotiates classically again."""
    applied = apply(change["from"])
    emit(
        "lab_step",
        {"step": "restored", "at": now(), "line": applied["line"], "message": applied["message"]},
    )
    group = negotiated(rescan())
    emit("lab_step", {"step": "rescanned", "at": now(), "group": group})
    if group == HYBRID_GROUP:
        raise LabError(f"after rollback the rescan still negotiated {group}")
    return change | {"state": "rolled-back", "rolled_back_at": now(), "rollback_group": group}
