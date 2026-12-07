"""The two record types everything else is built on.

Evidence is what a probe actually saw (command + raw output + hash).
Observation is one cryptographic fact parsed from evidence, about one function of one target.
"""

import hashlib
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

# The cryptographic functions Fieldbook assesses separately (SPEC §2, rule 3).
FUNCTIONS = (
    "key_exchange",  # negotiated in this connection
    "key_exchange_supported",  # accepted when offered alone (one observation per group)
    "server_auth",  # signature the server made during the handshake
    "cert_key",  # public key inside the leaf certificate
    "cert_signature",  # signature the issuer (CA) put on the certificate
    "host_key",  # SSH host key algorithm used to authenticate the server
    "symmetric",  # bulk cipher; assessed separately, never equated with RSA/ECC
)


def find(pattern: str, text: str) -> str | None:
    """First capture group of a multiline regex search, stripped; None when it does not match."""
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


@dataclass
class Evidence:
    id: str
    target: str
    probe: str
    command: list[str]
    output: str
    sha256: str
    started_at: str
    duration_ms: int
    exit_code: int | None
    error: str | None = None


@dataclass
class Observation:
    id: str
    target: str
    protocol: str
    function: str
    algorithm: str | None  # None when status is not "observed"
    evidence_id: str
    status: str = "observed"  # observed | unknown | unsupported
    params: dict = field(default_factory=dict)
    note: str | None = None
    classification: str | None = None  # filled by classify.py
    rule: str | None = None


def run_probe(target: str, probe: str, cmd: list[str], timeout: float, stdin: str = "") -> Evidence:
    """Run one probe command and keep everything it printed as evidence. Never raises."""
    started, t0 = now(), time.monotonic()
    error, code = None, None
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        output, code = proc.stdout + proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        output = (
            (e.stdout or b"").decode(errors="replace")
            if isinstance(e.stdout, bytes)
            else (e.stdout or "")
        )
        error = f"timed out after {timeout:g}s"
    except OSError as e:
        output, error = "", f"could not run probe: {e}"
    digest = hashlib.sha256(output.encode()).hexdigest()
    return Evidence(
        id=f"ev-{target}-{probe}-{digest[:8]}",
        target=target,
        probe=probe,
        command=cmd,
        output=output,
        sha256=digest,
        started_at=started,
        duration_ms=round((time.monotonic() - t0) * 1000),
        exit_code=code,
        error=error,
    )


def observe(
    obs: list[Observation],
    target: str,
    protocol: str,
    function: str,
    algorithm: str | None,
    evidence_id: str,
    status: str = "observed",
    note: str | None = None,
    params: dict | None = None,
) -> Observation:
    """Append one observation. Ids are `ob-<target>-<function>-<n>`; claims and the UI link by them."""
    o = Observation(
        id=f"ob-{target}-{function}-{len(obs) + 1}", target=target, protocol=protocol,
        function=function, algorithm=algorithm, evidence_id=evidence_id, status=status, note=note,
        params={k: v for k, v in (params or {}).items() if v is not None},
    )  # fmt: skip
    obs.append(o)
    return o
