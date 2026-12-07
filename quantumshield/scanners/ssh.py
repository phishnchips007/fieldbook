"""SSH scanner: reads the server's key-exchange offer and what was negotiated, then stops.

It uses the OpenSSH client with authentication method "none": the connection ends right after the
key exchange, so no credentials are ever sent and nothing runs on the server.
"""

import re

from quantumshield.model import Evidence, Observation, run_probe
from quantumshield.scope import Target

TIMEOUT = 10.0
# Pseudo-algorithms that signal protocol extensions, not real key exchange methods.
MARKERS = re.compile(r"^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$")


def _m(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


def parse(out: str) -> dict:
    # With -vv the client prints its own proposal first, then "peer server KEXINIT proposal".
    _, sep, server_part = out.partition("peer server KEXINIT proposal")
    kex_offer = _m(r"KEX algorithms: (\S+)", server_part) if sep else None
    hostkey_offer = _m(r"host key algorithms: (\S+)", server_part) if sep else None
    host_key = re.search(r"Server host key: (\S+) (\S+)", out)
    kex = _m(r"kex: algorithm: (\S+)", out)
    return {
        "completed": kex is not None,
        "software": _m(r"remote software version (\S+)", out),
        "kex": kex,
        "kex_offered": [a for a in (kex_offer or "").split(",") if a and not MARKERS.match(a)],
        "host_key_alg": _m(r"kex: host key algorithm: (\S+)", out),
        "host_key_offered": (hostkey_offer or "").split(",") if hostkey_offer else [],
        "host_key_type": host_key.group(1) if host_key else None,
        "host_key_fingerprint": host_key.group(2) if host_key else None,
        "cipher": _m(r"kex: server->client cipher: (\S+)", out),
        "error": _m(r"^(ssh: .*|.*Connection (?:refused|timed out).*)$", out),
    }


def scan(
    target: Target, ip: str, ca: str | None = None
) -> tuple[list[Evidence], list[Observation]]:
    cmd = [
        "ssh", "-vv", "-F", "/dev/null",
        "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"HostKeyAlias={target.name}", "-o", "ConnectTimeout=5",
        "-p", str(target.port), f"qs-probe@{ip}", "true",
    ]  # fmt: skip
    ev = run_probe(target.name, "ssh-kexinit", cmd, TIMEOUT)
    p = parse(ev.output)
    obs: list[Observation] = []

    def add(function: str, algorithm: str | None, **params) -> Observation:
        o = Observation(
            id=f"ob-{target.name}-{function}-{len(obs) + 1}", target=target.name, protocol="ssh",
            function=function, algorithm=algorithm, evidence_id=ev.id,
            params={k: v for k, v in params.items() if v is not None},
        )  # fmt: skip
        obs.append(o)
        return o

    if not p["completed"]:
        note = ev.error or p["error"] or "key exchange did not complete"
        for f in ("key_exchange", "host_key", "symmetric"):
            o = add(f, None)
            o.status, o.note = "unknown", note
        return [ev], obs

    add("key_exchange", p["kex"], software=p["software"], supported=p["kex_offered"])
    for alg in p["kex_offered"]:
        add("key_exchange_supported", alg)
    add("host_key", p["host_key_alg"], key_type=p["host_key_type"],
        fingerprint=p["host_key_fingerprint"], offered=p["host_key_offered"])  # fmt: skip
    add("symmetric", p["cipher"])
    return [ev], obs
