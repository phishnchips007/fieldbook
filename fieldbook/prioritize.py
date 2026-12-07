"""Two priority lanes, ranked by a small rules table (SPEC §7). Never one combined number.

Harvest-now-decrypt-later (HNDL): traffic recorded today with classical key exchange can be read
once a large quantum computer exists, so urgency grows with exposure, sensitivity and how long the
data must stay secret.
Authentication: a classical signature can only be forged once such a computer exists, but
certificate and PKI changes take years, so urgency grows with criticality and exposure.

Every item carries the inputs it used and where each came from, and the rule that fired.
"""

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from fieldbook.classify import AUTH, SAFE, UNSEEN
from fieldbook.scope import DEFAULT_ALLOWLIST

TIERS = ("first", "soon", "plan", "investigate", "needs-input")  # display order


@dataclass
class Input:
    name: str
    value: object
    source: str  # observed | declared | missing
    ref: str | None = None  # observation id or file the value came from


@dataclass
class Item:
    service: str
    lane: str  # hndl | auth
    tier: str
    rule: str
    reason: str
    inputs: list[Input] = field(default_factory=list)
    observation_ids: list[str] = field(default_factory=list)


# (rule id, tier, test, reason). The first matching rule wins. Tests see v = {input name: value}.
HNDL_RULES = [
    ("HNDL-UNSEEN", "investigate", lambda v: v["key_exchange"] in UNSEEN,
     "Key exchange could not be observed, so exposure is unknown, not safe"),
    ("HNDL-CONTEXT", "needs-input", lambda v: v["sensitivity"] is None or v["secrecy_years"] is None,
     "Classical key exchange, but sensitivity or secrecy lifetime is not declared"),
    ("HNDL-1", "first", lambda v: v["exposure"] == "public" and v["sensitivity"] == "high" and v["secrecy_years"] >= 5,
     "Public, highly sensitive data that must stay secret 5+ years, protected by classical key exchange"),
    ("HNDL-2", "soon", lambda v: v["sensitivity"] == "high" or v["secrecy_years"] >= 5,
     "Sensitive or long-lived data protected by classical key exchange"),
    ("HNDL-3", "plan", lambda v: True, "Classical key exchange on short-lived, less sensitive data"),
]  # fmt: skip
AUTH_RULES = [
    ("AUTH-UNSEEN", "investigate", lambda v: v["authentication"] in UNSEEN,
     "Authentication could not be observed"),
    ("AUTH-CONTEXT", "needs-input", lambda v: v["criticality"] is None,
     "Classical authentication, but criticality is not declared"),
    ("AUTH-1", "first", lambda v: v["exposure"] == "public" and v["criticality"] == "high",
     "Public, business-critical service that proves its identity with classical signatures"),
    ("AUTH-2", "soon", lambda v: v["exposure"] == "public" or v["criticality"] == "high",
     "Public or business-critical service with classical authentication"),
    ("AUTH-3", "plan", lambda v: True, "Internal, lower-criticality service with classical authentication"),
]  # fmt: skip
RULES = {"hndl": HNDL_RULES, "auth": AUTH_RULES}


DEFAULT_ASSETS = "lab/assets.yaml"


def load_assets(path: str | Path) -> dict[str, dict]:
    p = Path(path)
    if not p.exists():
        return {}
    return (yaml.safe_load(p.read_text()) or {}).get("services", {})


def _declared(ctx: dict, key: str, src: str) -> Input:
    return Input(key, ctx[key], "declared", src) if key in ctx else Input(key, None, "missing")


def prioritize(
    scan: dict,
    assets: dict[str, dict],
    assets_src: str = DEFAULT_ASSETS,
    allowlist_src: str = DEFAULT_ALLOWLIST,
) -> list[Item]:
    obs = scan["observations"]
    items: list[Item] = []
    for t in scan["targets"]:
        mine = [o for o in obs if o["target"] == t["name"]]
        kex = next((o for o in mine if o["function"] == "key_exchange"), None)
        auth = [o for o in mine if o["function"] in AUTH]
        ctx = assets.get(t["name"], {})
        exposure = Input("exposure", t["zone"], "observed", allowlist_src)

        kex_cls = kex["classification"] if kex else "unknown"
        if kex_cls not in SAFE:
            ins = [Input("key_exchange", kex_cls, "observed", kex and kex["id"]), exposure,
                   _declared(ctx, "sensitivity", assets_src), _declared(ctx, "secrecy_years", assets_src)]  # fmt: skip
            items.append(_rank(t["name"], "hndl", ins, [kex["id"]] if kex else []))

        # Ranked when any authentication function is classical, or none could be seen (also true
        # when nothing was observed). Skipped only when every one is post-quantum.
        ref = [o for o in auth if o["classification"] == "quantum-vulnerable"]
        if ref:
            auth_cls = "quantum-vulnerable"
        elif all(o["classification"] in UNSEEN for o in auth):
            auth_cls, ref = (auth[0]["classification"] if auth else "unknown"), auth
        else:
            continue
        ins = [Input("authentication", auth_cls, "observed", ref[0]["id"] if ref else None), exposure,
               _declared(ctx, "criticality", assets_src)]  # fmt: skip
        items.append(_rank(t["name"], "auth", ins, [o["id"] for o in ref]))
    return sorted(items, key=lambda i: (i.lane, TIERS.index(i.tier), i.service))


def _rank(service: str, lane: str, inputs: list[Input], obs_ids: list[str]) -> Item:
    v = {i.name: i.value for i in inputs}
    for rule, tier, test, reason in RULES[lane]:
        if test(v):
            return Item(service, lane, tier, rule, reason, inputs, obs_ids)
    raise AssertionError("the last rule in each lane always matches")


def unobserved(items: list[Item]) -> frozenset[tuple[str, str]]:
    """The (lane, service) pairs that could not be observed: nothing may be recommended for them."""
    return frozenset((i.lane, i.service) for i in items if i.tier == "investigate")
