import pytest

from quantumshield.classify import classify
from quantumshield.model import Observation


def cls(function, algorithm, status="observed"):
    o = Observation("o", "t", "tls", function, algorithm, "e", status=status)
    return classify(o).classification


@pytest.mark.parametrize(
    "function, algorithm, expected",
    [
        ("key_exchange", "X25519MLKEM768", "hybrid-pq"),
        ("key_exchange", "SecP384r1MLKEM1024", "hybrid-pq"),
        ("key_exchange", "mlkem768x25519-sha256", "hybrid-pq"),
        ("key_exchange", "sntrup761x25519-sha512@openssh.com", "hybrid-pq"),
        ("key_exchange", "MLKEM1024", "pq"),
        ("key_exchange", "X25519", "quantum-vulnerable"),
        ("key_exchange", "P-256", "quantum-vulnerable"),
        ("key_exchange", "curve25519-sha256", "quantum-vulnerable"),
        ("key_exchange", "diffie-hellman-group14-sha256", "quantum-vulnerable"),
        ("server_auth", "rsa_pss_rsae_sha256", "quantum-vulnerable"),
        ("server_auth", "ecdsa_secp256r1_sha256", "quantum-vulnerable"),
        ("cert_key", "RSA-2048", "quantum-vulnerable"),
        ("cert_key", "ML-DSA-65", "pq"),
        ("cert_signature", "sha256WithRSAEncryption", "quantum-vulnerable"),
        ("host_key", "ssh-ed25519", "quantum-vulnerable"),
        ("host_key", "rsa-sha2-512", "quantum-vulnerable"),
        # Symmetric ciphers are never lumped in with RSA/ECC (SPEC §2).
        ("symmetric", "TLS_AES_256_GCM_SHA384", "symmetric-review"),
        ("symmetric", "chacha20-poly1305@openssh.com", "symmetric-review"),
    ],
)
def test_rules(function, algorithm, expected):
    assert cls(function, algorithm) == expected


def test_hybrid_name_does_not_make_a_signature_pq():
    # A KEX rule must never fire for an authentication function.
    assert cls("server_auth", "X25519MLKEM768") == "unknown"


def test_unknown_and_unsupported_are_never_a_pass():
    assert cls("key_exchange", None, status="unknown") == "unknown"
    assert cls("key_exchange", "X25519MLKEM768", status="unknown") == "unknown"
    assert cls("key_exchange", None, status="unsupported") == "unsupported"
    assert cls("key_exchange", "brand-new-kex") == "unknown"
