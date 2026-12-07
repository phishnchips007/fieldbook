"""Deterministic classification: one observation -> one class, with the rule that decided it.

Rules are checked in order; the first match wins. Each rule names its standards source so a reader
(or the M3 validator) can trace why a class was given. No model is involved.
"""

import re
from dataclasses import dataclass

from fieldbook.model import Observation

SAFE = {"hybrid-pq", "pq"}  # some post-quantum protection
UNSEEN = {"unknown", "unsupported"}  # not assessed; never a pass (SPEC §2, rule 4)
KEX = {"key_exchange", "key_exchange_supported"}
AUTH = {"server_auth", "cert_key", "cert_signature", "host_key"}


@dataclass(frozen=True)
class Rule:
    id: str
    functions: frozenset[str]
    pattern: re.Pattern
    cls: str
    source: str
    note: str | None = None


def _r(id, functions, pattern, cls, source, note=None) -> Rule:
    return Rule(id, frozenset(functions), re.compile(pattern, re.I), cls, source, note)


RULES = (
    _r("SYM-1", {"symmetric"}, r".", "symmetric-review", "NIST IR 8547",
       "Symmetric ciphers are not broken by Shor's algorithm; key length is assessed separately."),
    _r("KEX-HYBRID-NIST", KEX, r"^(x25519mlkem\d+|secp\d+r1mlkem\d+|mlkem\d+x25519-sha256)$",
       "hybrid-pq", "FIPS 203 (ML-KEM)",
       "Hybrid: classical ECDH + ML-KEM. Protects confidentiality only; authentication is assessed separately."),
    _r("KEX-HYBRID-OTHER", KEX, r"^sntrup761x25519-sha512(@openssh\.com)?$", "hybrid-pq",
       "OpenSSH PQ documentation", "Hybrid, but its PQ part (sntrup761) is not a NIST standard."),
    _r("KEX-PQ", KEX, r"^mlkem(512|768|1024)$", "pq", "FIPS 203 (ML-KEM)"),
    _r("KEX-CLASSICAL", KEX,
       r"^(x25519|x448|p-\d+|curve25519-sha256(@libssh\.org)?|curve448-sha512|ecdh-sha2-.*|diffie-hellman-.*|dh-\d+|ffdhe\d+)$",
       "quantum-vulnerable", "NIST IR 8547",
       "Classical (EC)DH key exchange: exposed to harvest-now-decrypt-later."),
    _r("SIG-PQ", AUTH, r"(ml-?dsa|slh-?dsa)", "pq", "FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)"),
    _r("SIG-CLASSICAL", AUTH, r"(rsa|ecdsa|ed25519|ed448)", "quantum-vulnerable", "NIST IR 8547",
       "Classical signature/authentication key."),
)  # fmt: skip


def classify(o: Observation) -> Observation:
    if o.status == "unsupported":
        o.classification, o.rule = "unsupported", "STATUS-UNSUPPORTED"
        return o
    if o.status != "observed" or not o.algorithm:
        # Unknown is a result, never a pass (SPEC §2, rule 4).
        o.classification, o.rule = "unknown", "STATUS-UNKNOWN"
        return o
    for r in RULES:
        if o.function in r.functions and r.pattern.search(o.algorithm):
            o.classification, o.rule = r.cls, r.id
            return o
    o.classification, o.rule = "unknown", "NO-RULE"
    o.note = o.note or f"no classification rule matches {o.algorithm!r}"
    return o
