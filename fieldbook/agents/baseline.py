"""The deterministic baseline: the same kind of report the analyst writes, from templates and
rules, with no model (SPEC §8). It is what the AI analyst has to beat in the evals, and it is
what users without a model key see.
"""

from collections.abc import Callable

from fieldbook.agents.claims import Claim
from fieldbook.prioritize import Item

TIER = {"first": "act first", "soon": "act soon", "plan": "plan", "investigate": "investigate",
        "needs-input": "needs input"}  # fmt: skip
LANE = {"hndl": "harvest-now-decrypt-later", "auth": "authentication"}
HYBRID = {"tls": "X25519MLKEM768", "ssh": "mlkem768x25519-sha256"}
# From the IETF ECDHE-MLKEM draft abstract; tests/test_knowledge.py checks it is still there.
TLS13_QUOTE = "hybrid key agreement mechanisms for TLS 1.3"

Retriever = Callable[[str], list[dict]]


def _no_passages(_query: str) -> list[dict]:
    return []


def baseline(scan: dict, items: list[Item], retrieve: Retriever = _no_passages) -> list[Claim]:
    obs = {o["id"]: o for o in scan["observations"]}
    proto = {t["name"]: t["protocol"] for t in scan["targets"]}
    return [
        Claim(id=f"{it.lane}-{it.service}-{k}", lane=it.lane, service=it.service, **draft)
        for it in items
        for k, draft in enumerate(_drafts(it, obs, proto[it.service], retrieve), 1)
    ]


def _d(text: str, kind: str, obs=(), cites=(), quotes=()) -> dict:
    return {"text": text, "kind": kind, "observation_ids": list(obs), "citation_ids": list(cites),
            "quoted_spans": list(quotes)}  # fmt: skip


def _drafts(it: Item, obs: dict[str, dict], protocol: str, retrieve: Retriever) -> list[dict]:
    ids = it.observation_ids
    cited = [obs[i] for i in ids if i in obs]
    algs = ", ".join(dict.fromkeys(o["algorithm"] for o in cited if o.get("algorithm")))
    ranks = f"{it.service} ranks “{TIER[it.tier]}” in the {LANE[it.lane]} lane (rule {it.rule}): {it.reason}."
    what = "key exchange" if it.lane == "hndl" else "authentication"

    if it.tier == "investigate":
        note = next((o["note"] for o in cited if o.get("note")), "nothing could be observed")
        note = note if note.startswith(it.service) else f"{it.service}: {note}"
        return [_d(f"{note}. Its {what} is unknown, which is not a pass.", "uncertainty", ids)]
    if it.tier == "needs-input":
        missing = [i.name.replace("_", " ") for i in it.inputs if i.source == "missing"]
        verb = "is" if len(missing) == 1 else "are"
        return [_d(f"{it.service} uses {algs}, but its {' and '.join(missing)} {verb} not declared, "
                   "so it can't be ranked yet.", "uncertainty", ids)]  # fmt: skip

    if it.lane == "auth":
        return [
            _d(f"{it.service} proves its identity with {algs}, classified quantum-vulnerable.", "fact", ids),
            _d(ranks, "inference", ids),
            _d(f"Moving {it.service} to post-quantum signatures needs a certificate authority and "
               "clients that support them. Fieldbook does not plan that migration yet.", "uncertainty"),
        ]  # fmt: skip

    target = HYBRID[protocol]
    # store.search already puts final documents ahead of drafts.
    passages = [c for c in retrieve(target) if target.lower() in c["text"].lower()]
    version = next((o["params"].get("protocol") for o in cited if o.get("params")), None)
    if protocol == "tls" and version and version != "TLSv1.3":
        # Hybrid TLS groups only exist in TLS 1.3, so an older server has to move to TLS 1.3 first.
        tls13 = [c for c in retrieve(f"{target} {TLS13_QUOTE}")
                 if TLS13_QUOTE in " ".join(c["text"].split())]  # fmt: skip
        if passages and tls13:
            advice = _d(
                f"{it.service} offers only {version}, and the hybrid groups are defined as "
                f"“{TLS13_QUOTE}” (draft standard). Enable TLS 1.3 on {it.service} first, then hybrid "
                f"key exchange ({target}), keeping {algs} as a fallback.",
                "recommendation", ids, [passages[0]["id"], tls13[0]["id"]], [TLS13_QUOTE],
            )  # fmt: skip
        else:
            advice = _d(f"No standards passage explains how to move {it.service} off {version}, so "
                        "no change is recommended yet.", "uncertainty")  # fmt: skip
    elif passages:
        advice = _d(f"Enable hybrid key exchange ({target}) on {it.service}, keeping {algs} as a "
                    "fallback for clients that don't support it yet.", "recommendation", ids,
                    [passages[0]["id"]])  # fmt: skip
    else:
        advice = _d(f"No standards passage supports a recommendation for {it.service} yet, so none "
                    "is made.", "uncertainty")  # fmt: skip
    return [
        _d(f"{it.service} negotiated {algs} for key exchange, a classical method classified "
           "quantum-vulnerable.", "fact", ids),
        _d(f"Traffic recorded from {it.service} today could be decrypted once a large quantum "
           f"computer exists. {ranks}", "inference", ids),
        advice,
    ]  # fmt: skip
