"""Reports (SPEC §11): a Markdown summary, a CycloneDX 1.6 CBOM and an evidence bundle.

All three are built from a stored scan, with no model call. The CBOM lists what was observed as
cryptographic assets (assets, certificates, protocols), linked to the service that uses them,
so the results can feed other tools. Fieldbook's own class and the evidence behind each asset
travel as properties. Nothing unobserved becomes an asset: a service that could not be assessed
says so in its own properties instead, because unknown is never a pass.
"""

import hashlib
import io
import json
import zipfile
from datetime import datetime

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoFunction,
    CryptoPrimitive,
    CryptoProperties,
    ProtocolProperties,
    ProtocolPropertiesCipherSuite,
    ProtocolPropertiesType,
)
from cyclonedx.output.json import JsonV1Dot6

from fieldbook import __version__

MAIN = ("key_exchange", "server_auth", "host_key", "cert_key", "cert_signature", "symmetric")
CLASS = {"quantum-vulnerable": "Quantum-vulnerable", "hybrid-pq": "Hybrid post-quantum",
         "pq": "Post-quantum", "symmetric-review": "Symmetric: review", "unknown": "Unknown",
         "unsupported": "Unsupported"}  # fmt: skip
LANE = {"hndl": "Key exchange (harvest now, decrypt later)", "auth": "Authentication"}


def _date(v: str | datetime | None) -> datetime | None:
    """Timestamps arrive as datetimes from the database and as text from scan files."""
    return datetime.fromisoformat(v) if isinstance(v, str) else v


def _primitive(o: dict) -> tuple[CryptoPrimitive, list[CryptoFunction]]:
    name = o["algorithm"].lower()
    if o["function"] in ("key_exchange", "key_exchange_supported"):
        if "mlkem" in name or "sntrup" in name:
            return CryptoPrimitive.KEM, [CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE]
        return CryptoPrimitive.KEY_AGREE, [CryptoFunction.KEYDERIVE]
    if o["function"] == "symmetric":
        return CryptoPrimitive.AE, [CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT]
    return CryptoPrimitive.SIGNATURE, [CryptoFunction.SIGN, CryptoFunction.VERIFY]


def cbom(scan: dict) -> str:
    """The scan as a CycloneDX 1.6 BOM with cryptographic assets, as JSON."""
    bom = Bom()
    bom.metadata.timestamp = _date(scan.get("finished_at")) or _date(scan["started_at"])
    bom.metadata.component = Component(
        name=f"Fieldbook survey {scan['id']}", type=ComponentType.APPLICATION, bom_ref=scan["id"],
        properties=[Property(name=f"fieldbook:tool:{k}", value=v) for k, v in scan.get("tools", {}).items() if v],
    )  # fmt: skip
    bom.metadata.tools.components.add(
        Component(name="fieldbook", version=__version__, type=ComponentType.APPLICATION)
    )
    observed = [o for o in scan["observations"] if o["status"] == "observed" and o["algorithm"]]
    assets: dict[str, Component] = {}
    uses: dict[str, set[str]] = {}  # algorithm ref -> observation ids

    def algorithm(o: dict) -> BomRef:
        ref = f"crypto/algorithm/{o['algorithm']}"
        uses.setdefault(ref, set()).add(o["id"])
        if ref not in assets:
            primitive, functions = _primitive(o)
            vulnerable = o["classification"] == "quantum-vulnerable"
            assets[ref] = Component(
                name=o["algorithm"], type=ComponentType.CRYPTOGRAPHIC_ASSET, bom_ref=ref,
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.ALGORITHM,
                    algorithm_properties=AlgorithmProperties(
                        primitive=primitive, crypto_functions=functions,
                        # 0 = not quantum-resistant (NIST IR 8547). Higher levels are left unset: a
                        # hybrid's level depends on how its parts combine, and we don't claim one.
                        nist_quantum_security_level=0 if vulnerable else None),
                ),
                properties=[Property(name="fieldbook:classification", value=o["classification"]),
                            Property(name="fieldbook:rule", value=o["rule"])],
            )  # fmt: skip
        return assets[ref].bom_ref

    services, dependencies = [], {}
    for t in scan["targets"]:
        mine = [o for o in observed if o["target"] == t["name"]]
        missing = [o for o in scan["observations"] if o["target"] == t["name"]
                   and o["function"] in MAIN and o["status"] != "observed"]  # fmt: skip
        ref = f"service/{t['name']}"
        props = [Property(name="fieldbook:zone", value=t["zone"]),
                 Property(name="fieldbook:port", value=str(t["port"]))]  # fmt: skip
        props += [Property(name=f"fieldbook:not-observed:{o['function']}", value=f"{o['status']}: {o['note'] or 'no reason recorded'}")
                  for o in missing]  # fmt: skip
        services.append(
            Component(name=t["name"], type=ComponentType.APPLICATION, bom_ref=ref, properties=props)
        )
        deps = {
            algorithm(o) for o in mine if o["function"] != "symmetric" or t["protocol"] == "ssh"
        }
        by = {o["function"]: o for o in mine}
        if by.get("cert_key"):
            key, sig = by["cert_key"], by.get("cert_signature")
            p = key["params"]
            cert = Component(
                name=f"certificate of {t['name']} ({p.get('subject_cn')})", bom_ref=f"crypto/certificate/{t['name']}",
                type=ComponentType.CRYPTOGRAPHIC_ASSET,
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.CERTIFICATE,
                    certificate_properties=CertificateProperties(
                        subject_name=p.get("subject_cn"), issuer_name=(sig or {}).get("params", {}).get("issuer_cn"),
                        not_valid_before=_date(p.get("not_before")), not_valid_after=_date(p.get("not_after")),
                        subject_public_key_ref=algorithm(key), signature_algorithm_ref=sig and algorithm(sig),
                        certificate_format="X.509"),
                ),
                properties=[Property(name="fieldbook:evidence", value=key["evidence_id"])],
            )  # fmt: skip
            assets[str(cert.bom_ref)] = cert
            deps.add(cert.bom_ref)
        kex = by.get("key_exchange")
        version = (kex or {}).get("params", {}).get("protocol") or ""
        suites = [ProtocolPropertiesCipherSuite(name=o["algorithm"]) for o in mine
                  if o["function"] == "symmetric" and t["protocol"] == "tls"]  # fmt: skip
        if mine:
            proto = Component(
                name=f"{t['protocol'].upper()} on {t['name']}", bom_ref=f"crypto/protocol/{t['name']}",
                type=ComponentType.CRYPTOGRAPHIC_ASSET,
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.PROTOCOL,
                    protocol_properties=ProtocolProperties(
                        type=ProtocolPropertiesType.TLS if t["protocol"] == "tls" else ProtocolPropertiesType.SSH,
                        version=version.removeprefix("TLSv") or None, cipher_suites=suites or None,
                        crypto_refs=sorted({algorithm(o) for o in mine if o["function"] != "symmetric"
                                            or t["protocol"] == "ssh"}, key=str)),
                ),
            )  # fmt: skip
            assets[str(proto.bom_ref)] = proto
            deps.add(proto.bom_ref)
        dependencies[ref] = deps

    for c in assets.values():
        if str(c.bom_ref) in uses:
            c.properties.add(
                Property(
                    name="fieldbook:observations", value=" ".join(sorted(uses[str(c.bom_ref)]))
                )
            )
    for s in services:
        bom.components.add(s)
        bom.register_dependency(
            s, [assets[str(r)] for r in sorted(dependencies[str(s.bom_ref)], key=str)]
        )
    for c in assets.values():
        bom.components.add(c)
    bom.register_dependency(bom.metadata.component, services)  # the survey covers these services
    return JsonV1Dot6(bom).output_as_string(indent=2)


def _cell(by: dict, function: str) -> str:
    o = by.get(function)
    return f"{o['algorithm'] or o['status']} ({CLASS[o['classification']].lower()})" if o else "–"


def markdown(scan: dict, plan: dict, change: dict | None) -> str:
    """A readable summary of one survey: what was found, the plan, the lab result, the gaps."""
    obs = [o for o in scan["observations"] if o["function"] in MAIN]
    counts = {c: sum(o["classification"] == c for o in obs) for c in CLASS}
    lines = [
        f"# Fieldbook survey {scan['id']}",
        "",
        f"Surveyed {_date(scan['started_at']):%Y-%m-%d %H:%M} UTC · {len(scan['targets'])} services · "
        + ", ".join(f"{k} {v}" for k, v in scan.get("tools", {}).items() if v),
        "",
        "Evidence-first: every finding below comes from a handshake Fieldbook made and kept. "
        "Unknown and unsupported are never a pass.",
        "",
        "## What was found",
        "",
        "| Class | Observations |",
        "|---|---|",
        *[f"| {CLASS[c]} | {n} |" for c, n in counts.items() if n],
        "",
        "## Services",
        "",
        "| Service | Zone | Key exchange | Authentication | Certificate key |",
        "|---|---|---|---|---|",
    ]
    for t in scan["targets"]:
        by = {o["function"]: o for o in obs if o["target"] == t["name"]}
        auth = "host_key" if t["protocol"] == "ssh" else "server_auth"
        lines.append(
            f"| {t['name']} | {t['zone']} | {_cell(by, 'key_exchange')} | {_cell(by, auth)} | {_cell(by, 'cert_key')} |"
        )

    writer = (
        "the AI analyst (every sentence checked by the validator)"
        if plan["source"] == "analyst"
        else "the rules-based baseline"
    )
    lines += [
        "",
        "## Migration plan",
        "",
        f"Written by {writer}. Rejected sentences are kept and marked.",
        "",
    ]
    for lane in ("hndl", "auth"):
        lines += [f"### {LANE[lane]}", ""]
        for it in (i for i in plan["items"] if i["lane"] == lane):
            lines.append(f"**{it['service']}**: {it['tier']} (rule {it['rule']}: {it['reason']})")
            lines.append("")
            for c in (
                c for c in plan["claims"] if c["lane"] == lane and c["service"] == it["service"]
            ):
                cites = "".join(f" [{i}]" for i in c["citation_ids"])
                mark = (
                    ""
                    if c["status"] == "accepted"
                    else f" *(rejected: {'; '.join(c['problems'])})*"
                )
                lines.append(f"- {c['kind'].capitalize()}: {c['text']}{cites}{mark}")
            lines.append("")
    if plan.get("passages"):
        lines += ["### Sources", ""]
        lines += [f"- [{i}] {p['publisher']}, {p['title']}{' (draft)' if p['status'] == 'draft' else ''}, {p['section']}. {p.get('url', '')}"
                  for i, p in sorted(plan["passages"].items())]  # fmt: skip
        lines.append("")

    if change and change.get("rescan"):
        kex = next(
            (o["algorithm"] for o in change["rescan"] if o["function"] == "key_exchange"), None
        )
        lines += ["## Verification lab (latest change)", "",
                  f"Change `{change['lines']['from']}` → `{change['lines']['to']}` on {change['target']}, "
                  f"approved by {change['approved']['by']} at {change['approved']['at'][:16]}. "
                  f"Rescan negotiated **{kex}**. State now: {change['state']}.", ""]  # fmt: skip
        if b := change.get("benchmark"):
            slower = sum(r["hybrid"] > r["classical"] for r in b["rounds"])
            lines += [f"Handshake time, median of 500 each in {len(b['rounds'])} alternating rounds: classical "
                      f"{b['classical']['median_ms']:.2f} ms, hybrid {b['hybrid']['median_ms']:.2f} ms; hybrid was "
                      f"slower in {slower} of {len(b['rounds'])} rounds. Measured on one machine, where repeated runs have "
                      "landed on both sides of zero: the bytes on the wire are the cost that repeats.", ""]  # fmt: skip
        if after := change.get("after"):
            lines += ["| Client | Negotiated after |", "|---|---|"]
            lines += [
                f"| {r['client']} ({r.get('version', '')}) | {r['group'] or 'failed: ' + str(r['error'])} |"
                for r in after["grid"]
            ]
            lines.append("")
        if change.get("gaps"):
            lines += ["Still classical:", "", *[f"- {g}" for g in change["gaps"]], ""]

    lines += ["## Not observed", ""]
    unseen = [o for o in obs if o["status"] != "observed"]
    lines += [
        f"- {o['target']} · {o['function'].replace('_', ' ')}: {o['status']}. {o['note'] or ''}".rstrip()
        for o in unseen
    ] or ["Nothing: every function of every service was observed."]
    lines += ["", "---", "", "Classes follow the rules in Fieldbook's classification table; priorities follow its published "
              "rules. No score or probability of compromise is given. This report does not state that anything is "
              "safe against quantum attacks, only what was observed and what changes are recommended.", ""]  # fmt: skip
    return "\n".join(lines)


def bundle(scan: dict, evidence: list[dict]) -> bytes:
    """A zip of the raw evidence, each probe's output checked against the hash taken when it was
    recorded, with a manifest of every file's sha256."""
    buf, manifest = io.BytesIO(), {}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:

        def put(path: str, text: str) -> None:
            z.writestr(path, text)
            manifest[path] = hashlib.sha256(text.encode()).hexdigest()

        put("inventory.json", json.dumps(scan, indent=1, default=str))
        put("evidence.json", json.dumps([{k: v for k, v in e.items() if k != "output"} for e in evidence],
                                        indent=1, default=str))  # fmt: skip
        for e in evidence:
            ok = hashlib.sha256(e["output"].encode()).hexdigest() == e["sha256"]
            if not ok:
                raise ValueError(
                    f"evidence {e['id']} no longer matches the hash taken when it was recorded"
                )
            put(f"evidence/{e['id']}.txt", e["output"])
        put("README.txt", (
            f"Raw evidence for Fieldbook survey {scan['id']}.\n\n"
            "evidence/<id>.txt is each probe's output exactly as recorded; inventory.json says which observation came "
            "from which evidence id; evidence.json gives the command, time and exit code of each probe. MANIFEST.json lists the sha256 of every "
            "file, so anyone can check that nothing was changed after the survey.\n"))  # fmt: skip
        z.writestr("MANIFEST.json", json.dumps(manifest, indent=1, sort_keys=True))
    return buf.getvalue()
