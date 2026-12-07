"""Parsers run against real transcripts captured from the lab (tests/fixtures)."""

from pathlib import Path

import pytest

from fieldbook.model import Evidence
from fieldbook.scanners import ssh, tls

FIX = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIX / name).read_text()


@pytest.mark.parametrize(
    "name, group, protocol, sig",
    [
        ("edge-gateway", "X25519MLKEM768", "TLSv1.3", "ecdsa_secp256r1_sha256"),
        ("payments-api", "X25519", "TLSv1.3", "rsa_pss_rsae_sha256"),
        ("auth-service", "X25519MLKEM768", "TLSv1.3", "rsa_pss_rsae_sha256"),
        ("internal-api", "P-256", "TLSv1.2", "rsa_pss_rsae_sha256"),
    ],
)
def test_tls_handshake_fields(name, group, protocol, sig):
    h = tls.parse_handshake(read(f"tls-{name}.txt"))
    assert h["completed"] and h["verified"]
    assert (h["group"], h["protocol"], h["server_sig"]) == (group, protocol, sig)
    assert h["certs"] and h["bytes_read"] > 0


def test_hybrid_handshake_reads_more_bytes_than_classical():
    hybrid = tls.parse_handshake(read("tls-edge-gateway.txt"))["bytes_read"]
    classical = tls.parse_handshake(read("tls-payments-api.txt"))["bytes_read"]
    assert hybrid > classical  # the ML-KEM ciphertext is on the wire


def test_failed_handshake_is_not_treated_as_verified():
    # OpenSSL still prints "Verify return code: 0 (ok)" here; the parser must not believe it.
    out = read("tls-legacy-reports.txt")
    h = tls.parse_handshake(out)
    assert not h["completed"] and not h["verified"] and h["group"] is None
    ev = Evidence("e", "legacy-reports", "p", [], out, "", "", 0, 1)
    assert tls.failure_reason(h, ev)[0] == "unsupported"


def test_cert_description_has_public_fields_only():
    cert = tls.describe_cert(tls.parse_handshake(read("tls-payments-api.txt"))["certs"][0])
    assert cert["key_algorithm"] == "RSA-2048"
    assert cert["signature_algorithm"] == "sha256WithRSAEncryption"
    assert cert["subject_cn"] == "payments-api" and cert["san"] == ["payments-api"]
    assert "PRIVATE" not in str(cert)


@pytest.mark.parametrize(
    "temp, group",
    [
        ("X25519, 253 bits", "X25519"),
        ("ECDH, prime256v1, 256 bits", "P-256"),
        ("DH, 2048 bits", "DH-2048"),
    ],
)
def test_classical_group_names_are_normalised(temp, group):
    assert tls.negotiated_group(f"Peer Temp Key: {temp}\n") == group


def test_ssh_reads_server_offer_not_client_offer():
    p = ssh.parse(read("ssh-old-bastion.txt"))
    assert p["kex"] == "curve25519-sha256" and p["host_key_alg"] == "rsa-sha2-512"
    # The client offers mlkem768x25519-sha256; the old server does not, so it must not appear.
    assert p["kex_offered"] == ["curve25519-sha256", "ecdh-sha2-nistp256"]


def test_ssh_modern_server():
    p = ssh.parse(read("ssh-bastion.txt"))
    assert p["kex"] == "mlkem768x25519-sha256" and p["host_key_type"] == "ssh-ed25519"
    assert not any(a.startswith(("ext-info", "kex-strict")) for a in p["kex_offered"])


def test_ssh_unreachable():
    p = ssh.parse("ssh: connect to host 172.30.0.9 port 22: Connection refused\n")
    assert not p["completed"] and "refused" in p["error"]


def _replay(monkeypatch, module, transcript: str) -> None:
    """Every probe "prints" the recorded transcript, so a whole scan runs without a network."""

    def fake(target, probe, cmd, timeout, stdin=""):
        return Evidence(f"ev-{target}-{probe}", target, probe, cmd, transcript, "h", "t", 1, 0)

    monkeypatch.setattr(module, "run_probe", fake)


def test_a_whole_tls_scan_builds_observations_from_a_transcript(monkeypatch):
    from fieldbook.scope import Target

    _replay(monkeypatch, tls, read("tls-edge-gateway.txt"))
    _, obs = tls.scan(Target("edge-gateway", 443, "tls", "public"), "127.0.0.1", "ca.crt")
    kex = obs[0]
    assert (kex.id, kex.algorithm, kex.params["protocol"]) == (
        "ob-edge-gateway-key_exchange-1", "X25519MLKEM768", "TLSv1.3",
    )  # fmt: skip
    assert [o.function for o in obs][:5] == list(tls.MAIN_FUNCTIONS[:4]) + ["symmetric"]
    assert kex.params["supported_groups"] == ["X25519MLKEM768"]


def test_a_whole_ssh_scan_builds_observations_from_a_transcript(monkeypatch):
    from fieldbook.scope import Target

    _replay(monkeypatch, ssh, read("ssh-bastion.txt"))
    _, obs = ssh.scan(Target("bastion", 22, "ssh", "internal"), "127.0.0.1")
    assert obs[0].id == "ob-bastion-key_exchange-1" and obs[0].status == "observed"
    assert {o.function for o in obs} == set(ssh.MAIN_FUNCTIONS) | {"key_exchange_supported"}


def test_chain_records_who_issued_each_certificate():
    """A server that sends its intermediate CA: the trust map reads issuer and key from the chain."""
    certs = tls.parse_handshake(read("tls-auth-service-chain.txt"))["certs"]
    leaf, inter = (tls.describe_cert(c) for c in certs)
    assert leaf["issuer_cn"] == inter["subject_cn"] == "Fieldbook Lab Internal CA"
    assert leaf["signature_algorithm"] == "ecdsa-with-SHA384"
    assert inter["key_algorithm"] == "ECDSA-P-384" and inter["issuer_cn"] == "Fieldbook Lab Test CA"
