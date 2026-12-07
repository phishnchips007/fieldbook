"""Claims and the deterministic validator (SPEC §8).

Every sentence Fieldbook shows about a scan is a Claim that points at the observations and
standards passages it rests on. The validator never writes prose; it only checks:
  - the kind is known, and every cited id exists
  - every algorithm, group or key size named in the text appears in something the claim cites
  - every quoted span appears word for word in a cited passage
  - facts cite an observation; recommendations cite an observation and a standards passage
  - no recommendation for a service whose function could not be observed: the honest answer there
    is what is unknown and how to find out, which is an uncertainty
  - no forbidden wording: "quantum-safe", "compliant", "fully protected", "RSA is broken",
    or a probability of compromise
"""

import re
from dataclasses import asdict, dataclass, field

from fieldbook.scanners.tls import CANDIDATE_GROUPS

KINDS = ("fact", "inference", "recommendation", "uncertainty")

# Names the validator checks. Family names like "ML-KEM" are left out on purpose: they describe a
# standard, not a value read from a handshake.
KNOWN_NAMES = set(CANDIDATE_GROUPS) | {
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P-256", "ECDSA-P-384", "Ed25519", "Ed448",
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256",
    "ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512",
}  # fmt: skip

FORBIDDEN = [
    (re.compile(r"quantum[- ]?(safe|proof)", re.I), 'says "quantum-safe" or "quantum-proof"'),
    (re.compile(r"\bcompliant\b", re.I), 'says "compliant"'),
    (re.compile(r"fully protected", re.I), 'says "fully protected"'),
    (re.compile(r"\b(RSA|ECC|ECDSA|ECDH|elliptic[- ]curve)\b[^.]{0,40}\b(is|are|has been|have been)\s+broken", re.I),
     "claims classical cryptography is broken"),
    (re.compile(r"(\d+(\.\d+)?\s?%[^.]{0,30}(chance|probab|likel))|((probability|chance|likelihood|odds)\s+(of|that)[^.]{0,40}(break|compromis|decrypt|crack))", re.I),
     "states a probability of compromise"),
]  # fmt: skip


@dataclass
class Claim:
    id: str
    text: str
    kind: str
    observation_ids: list[str] = field(default_factory=list)
    citation_ids: list[str] = field(default_factory=list)
    quoted_spans: list[str] = field(default_factory=list)
    lane: str | None = None  # the plan item this claim belongs to, if any
    service: str | None = None


def _names_in(text: str, names: set[str]) -> set[str]:
    """Names that appear in text as whole tokens, so X25519 does not match inside X25519MLKEM768."""
    return {
        n for n in names if re.search(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", text, re.I)
    }


def _without(params: dict | None, key: str) -> dict:
    return {k: v for k, v in (params or {}).items() if k != key}


def _norm(s: str) -> str:
    return " ".join(s.split()).lower()


Unobserved = frozenset[tuple[str, str]]  # (lane, service) pairs ranked "investigate"


def validate(
    claim: Claim, observations: dict[str, dict], chunks: dict[str, dict],
    unobserved: Unobserved = frozenset(),
) -> list[str]:  # fmt: skip
    """Return the problems with a claim. An empty list means it is accepted."""
    problems = []
    if claim.kind not in KINDS:
        problems.append(f"unknown kind {claim.kind!r}")
    if not claim.text.strip():
        problems.append("empty text")
    problems += [
        f"cites unknown observation {i}" for i in claim.observation_ids if i not in observations
    ]
    problems += [f"cites unknown passage {i}" for i in claim.citation_ids if i not in chunks]
    obs = [observations[i] for i in claim.observation_ids if i in observations]
    cited = [chunks[i] for i in claim.citation_ids if i in chunks]

    names = KNOWN_NAMES | {o["algorithm"] for o in observations.values() if o.get("algorithm")}
    # A group the server refused is not evidence for it, so rejected_groups never supports a name.
    support = " ".join(
        [f"{o.get('algorithm') or ''} {_without(o.get('params'), 'rejected_groups')}" for o in obs]
        + [c["text"] for c in cited]
    )
    for n in sorted(_names_in(claim.text, names)):
        if not _names_in(support, {n}):
            problems.append(f"names {n}, which nothing it cites contains")

    passages = [_norm(c["text"]) for c in cited]
    for q in claim.quoted_spans:
        if not any(_norm(q) in p for p in passages):
            problems.append(f"quote not found word for word in a cited passage: {q[:60]!r}")

    if claim.kind == "fact" and not claim.observation_ids:
        problems.append("a fact must cite at least one observation")
    if claim.kind == "recommendation" and not (claim.observation_ids and claim.citation_ids):
        problems.append("a recommendation must cite an observation and a standards passage")
    if claim.kind == "recommendation" and (claim.lane, claim.service) in unobserved:
        problems.append(f"recommends a change for {claim.service}, whose {claim.lane} could not be "
                        "observed; say what is unknown and how to find out (an uncertainty)")  # fmt: skip
    problems += [f"forbidden wording: {why}" for rx, why in FORBIDDEN if rx.search(claim.text)]
    return problems


def review(
    claims: list[Claim], observations: dict[str, dict], chunks: dict[str, dict],
    unobserved: Unobserved = frozenset(),
) -> list[dict]:  # fmt: skip
    """Validate every claim; the result is what the UI and the eval read."""
    checked = [(c, validate(c, observations, chunks, unobserved)) for c in claims]
    return [
        {**asdict(c), "status": "rejected" if p else "accepted", "problems": p} for c, p in checked
    ]
