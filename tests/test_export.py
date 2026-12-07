"""Reports: the CBOM is valid CycloneDX 1.6, the summary keeps rejected sentences, and the
evidence bundle can be checked against its hashes."""

import hashlib
import io
import json
import zipfile

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from fastapi.testclient import TestClient

from fieldbook import api, export


@pytest.fixture
def stored(scan):
    """The fixture scan in the shape the database returns it."""
    return scan | {"id": scan["scan_id"]}


def components(doc: dict) -> dict[str, dict]:
    return {c["bom-ref"]: c for c in doc["components"]}


def props(c: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def test_cbom_is_valid_cyclonedx_1_6(stored):
    from datetime import datetime

    text = export.cbom(stored)
    # The database hands timestamps over as datetimes rather than text; both work.
    as_db = stored | {"started_at": datetime.fromisoformat(stored["started_at"]),
                      "finished_at": datetime.fromisoformat(stored["finished_at"])}  # fmt: skip
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(export.cbom(as_db)) is None
    assert export.markdown(as_db, PLAN, None).count("Surveyed 2026-12-07 02:37 UTC") == 1
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(text) is None
    assert json.loads(text)["specVersion"] == "1.6"


def test_cbom_lists_what_was_observed_as_crypto_assets(stored):
    doc = json.loads(export.cbom(stored))
    c = components(doc)
    hybrid = c["crypto/algorithm/X25519MLKEM768"]["cryptoProperties"]
    assert (
        hybrid["assetType"] == "algorithm" and hybrid["algorithmProperties"]["primitive"] == "kem"
    )
    assert "nistQuantumSecurityLevel" not in hybrid["algorithmProperties"]  # no level is claimed
    rsa = c["crypto/algorithm/RSA-2048"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert props(rsa)["fieldbook:classification"] == "quantum-vulnerable"
    cert = c["crypto/certificate/payments-api"]["cryptoProperties"]["certificateProperties"]
    assert cert["subjectPublicKeyRef"] == "crypto/algorithm/RSA-2048"
    deps = {d["ref"]: set(d.get("dependsOn", [])) for d in doc["dependencies"]}
    assert {"crypto/certificate/payments-api", "crypto/protocol/payments-api"} <= deps[
        "service/payments-api"
    ]
    ssh = c["crypto/protocol/bastion"]["cryptoProperties"]["protocolProperties"]
    assert (
        ssh["type"] == "ssh" and "crypto/algorithm/mlkem768x25519-sha256" in ssh["cryptoRefArray"]
    )


def test_a_service_that_was_not_observed_gets_no_assets_and_says_why(stored):
    doc = json.loads(export.cbom(stored))
    c = components(doc)
    assert not any(k.endswith("/ledger-db") for k in c if k.startswith("crypto/"))
    reasons = props(c["service/ledger-db"])
    assert reasons["fieldbook:not-observed:key_exchange"].startswith(
        "unknown: ledger-db did not resolve"
    )
    deps = {d["ref"]: d.get("dependsOn", []) for d in doc["dependencies"]}
    assert deps["service/ledger-db"] == []


PLAN = {
    "source": "baseline",
    "items": [{"lane": "hndl", "service": "payments-api", "tier": "first", "rule": "HNDL-1", "reason": "public"}],
    "claims": [
        {"lane": "hndl", "service": "payments-api", "kind": "fact", "text": "payments-api negotiated X25519.",
         "citation_ids": [], "status": "accepted", "problems": []},
        {"lane": "hndl", "service": "payments-api", "kind": "recommendation", "text": "Enable X448.",
         "citation_ids": ["openssl#1"], "status": "rejected", "problems": ["names X448, which nothing it cites contains"]},
    ],
    "passages": {"openssl#1": {"publisher": "OpenSSL", "title": "OpenSSL 3.5 release notes", "status": "final",
                               "section": "Major changes", "url": "https://openssl-library.org"}},
}  # fmt: skip


def test_summary_keeps_rejected_sentences_and_unobserved_services(stored):
    md = export.markdown(stored, PLAN, None)
    assert "| payments-api | public | X25519 (quantum-vulnerable)" in md
    assert "- Recommendation: Enable X448. [openssl#1] *(rejected: names X448" in md
    assert "- [openssl#1] OpenSSL, OpenSSL 3.5 release notes, Major changes." in md
    assert "ledger-db · key exchange: unknown." in md
    assert "quantum-safe" not in md.lower() and "compliant" not in md.lower()


def test_summary_reports_the_lab_change(stored):
    change = {"target": "payments-api", "state": "applied", "approved": {"by": "Ali", "at": "2026-12-07T08:41:00"},
              "lines": {"from": "a;", "to": "b;"}, "rescan": [{"function": "key_exchange", "algorithm": "X25519MLKEM768"}],
              "benchmark": {"classical": {"median_ms": 1.2}, "hybrid": {"median_ms": 1.3},
                            "rounds": [{"classical": 1.2, "hybrid": 1.3}, {"classical": 1.3, "hybrid": 1.2}]},
              "after": {"grid": [{"client": "OpenSSL 3.0 s_client", "version": "3.0.19", "group": "X25519"}]},
              "gaps": ["Certificate key remains RSA-2048 (quantum-vulnerable)."]}  # fmt: skip
    md = export.markdown(stored, PLAN, change)
    assert "approved by Ali" in md and "Rescan negotiated **X25519MLKEM768**" in md
    assert "hybrid was slower in 1 of 2 rounds" in md and "- Certificate key remains RSA-2048" in md


def evidence(text="handshake bytes"):
    return [
        {
            "id": "ev-1",
            "target": "payments-api",
            "output": text,
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
    ]


def test_evidence_bundle_files_match_their_manifest(stored):
    z = zipfile.ZipFile(io.BytesIO(export.bundle(stored, evidence())))
    manifest = json.loads(z.read("MANIFEST.json"))
    assert set(manifest) == {"inventory.json", "evidence.json", "evidence/ev-1.txt", "README.txt"}
    for path, digest in manifest.items():
        assert hashlib.sha256(z.read(path)).hexdigest() == digest
    assert "output" not in json.loads(z.read("evidence.json"))[0]


def test_evidence_that_no_longer_matches_its_hash_is_refused(stored):
    bad = evidence()
    bad[0]["output"] = "edited afterwards"
    with pytest.raises(ValueError, match="no longer matches"):
        export.bundle(stored, bad)


def test_export_endpoint_names_the_file_and_refuses_unknown_kinds(stored, monkeypatch):
    client = TestClient(api.app, base_url="http://localhost")
    monkeypatch.setattr(api.db, "get_scan", lambda sid: stored if sid == stored["id"] else None)
    r = client.get(f"/api/scans/{stored['id']}/export/cbom.json")
    assert r.status_code == 200 and r.headers["content-type"] == "application/vnd.cyclonedx+json"
    assert (
        r.headers["content-disposition"]
        == f'attachment; filename="fieldbook-{stored["id"]}-cbom.json"'
    )
    assert client.get(f"/api/scans/{stored['id']}/export/secrets.txt").status_code == 404
    assert client.get("/api/scans/nope/export/cbom.json").status_code == 404
