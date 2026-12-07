"""The topology map (SPEC §11, decision D6): services, the CAs that issued their certificates, and
how each connection is known.

- observed: certificate trust, read from the chain a server sent in its handshake. Every
  certificate under a CA depends on it, so signature migration has to start there.
- declared: `depends_on` in assets.yaml, written by a person. Fieldbook doesn't watch traffic.

Each node carries its worst class per lane and the observation behind it, so the map can open the
same evidence drawer as the matrix.
"""

from fieldbook.classify import AUTH, RULES

# Worst first. Not assessed ranks right after vulnerable: it is never a pass.
RANK = ("quantum-vulnerable", "unknown", "unsupported", "hybrid-pq", "pq")
# HNDL is about the group actually negotiated, as in the matrix and the priorities; groups a server
# merely also accepts are listed in its evidence.
LANES = {"hndl": {"key_exchange"}, "auth": AUTH}


def topology(scan: dict, assets: dict[str, dict], assets_src: str) -> dict:
    obs = scan["observations"]
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str], dict] = {}

    for t in scan["targets"]:
        mine = [o for o in obs if o["target"] == t["name"]]
        nodes[t["name"]] = {"id": t["name"], "kind": "service", "zone": t["zone"],
                            "protocol": t["protocol"], "lanes": {
                                lane: _worst([o for o in mine if o["function"] in fns])
                                for lane, fns in LANES.items()}}  # fmt: skip

    def ca(cn: str, key: str | None = None) -> str:
        node = nodes.setdefault(f"ca:{cn}", {"id": f"ca:{cn}", "kind": "ca", "label": cn,
                                             "key_algorithm": None, "lanes": {"auth": None}})  # fmt: skip
        if key and not node["key_algorithm"]:  # seen in a chain: its key type is observed too
            node["key_algorithm"] = key
            node["lanes"]["auth"] = {"class": _classify_key(key), "observation_id": None}
        return node["id"]

    for o in obs:
        p = o.get("params") or {}
        if o["function"] != "cert_signature" or not p.get("issuer_cn"):
            continue
        edge = {"provenance": "observed", "label": "issued the certificate",
                "observation_id": o["id"], "evidence_id": o["evidence_id"]}  # fmt: skip
        edges[(ca(p["issuer_cn"]), o["target"])] = {
            "source": ca(p["issuer_cn"]),
            "target": o["target"],
        } | edge
        for c in p.get("chain") or []:
            child = ca(c["subject_cn"], c["key_algorithm"])
            if c.get("issuer_cn") and c["issuer_cn"] != c["subject_cn"]:  # a root signs itself
                edges[(ca(c["issuer_cn"]), child)] = {
                    "source": ca(c["issuer_cn"]),
                    "target": child,
                } | edge

    for name, ctx in assets.items():
        for dep in ctx.get("depends_on") or []:
            for n in (name, dep):  # declared but not in the allowlist: drawn, never scanned
                nodes.setdefault(
                    n, {"id": n, "kind": "declared", "lanes": {"hndl": None, "auth": None}}
                )
            edges.setdefault((name, dep), {"source": name, "target": dep, "provenance": "declared",
                                           "label": "depends on", "ref": assets_src})  # fmt: skip

    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


def _worst(mine: list[dict]) -> dict | None:
    """The lane's worst observation, so the node's colour links to its evidence."""
    ranked = [o for o in mine if o.get("classification") in RANK]
    if not ranked:
        return None
    o = min(ranked, key=lambda o: RANK.index(o["classification"]))
    return {"class": o["classification"], "observation_id": o["id"]}


def _classify_key(key: str) -> str:
    """A CA key seen in a chain, classified with the same rules as a certificate key."""
    rule = next((r for r in RULES if "cert_key" in r.functions and r.pattern.search(key)), None)
    return rule.cls if rule else "unknown"
