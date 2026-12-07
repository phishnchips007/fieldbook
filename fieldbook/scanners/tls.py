"""TLS scanner: real handshakes with `openssl s_client` (OpenSSL 3.5+), parsed into observations.

Two kinds of probe:
- default: one normal handshake -> what is NEGOTIATED (group, cipher, signature, certificate).
- group:   one handshake per candidate group, offered alone -> what is SUPPORTED.
Key exchange is read from the handshake itself, never inferred from the cipher or certificate.
"""

import re

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from fieldbook.model import Evidence, Observation, find, observe, run_probe
from fieldbook.scope import Target

TIMEOUT = 10.0
CANDIDATE_GROUPS = (
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM512", "MLKEM768", "MLKEM1024",
    "X25519", "X448", "P-256", "P-384", "P-521",
)  # fmt: skip
CURVES = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
MAIN_FUNCTIONS = ("key_exchange", "server_auth", "cert_key", "cert_signature", "symmetric")
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def negotiated_group(out: str) -> str | None:
    """TLS 1.3 PQ/hybrid groups print 'Negotiated TLS1.3 group'; classical ones print 'Peer Temp Key'."""
    g = find(r"^Negotiated TLS1\.3 group: (\S+)", out)
    if g and g != "<NULL>":
        return g
    # e.g. "X25519, 253 bits" | "ECDH, prime256v1, 256 bits"
    temp = find(r"^Peer Temp Key: (.+)$", out)
    if not temp:
        return None
    parts = [p.strip() for p in temp.split(",")]
    if parts[0] == "ECDH" and len(parts) > 1:
        return CURVES.get(parts[1], parts[1])
    if parts[0] == "DH" and len(parts) > 1:
        return f"DH-{parts[1].split()[0]}"
    return parts[0]


def parse_handshake(out: str) -> dict:
    new = re.search(r"^New, (\S+), Cipher is (\S+)", out, re.M)
    completed = bool(new) and new.group(2) != "(NONE)"
    rw = re.search(r"handshake has read (\d+) bytes and written (\d+) bytes", out)
    # "Verification: OK" / "Verification error: <why>" is printed for TLS 1.2 and 1.3 alike.
    verify = find(r"^Verification(?: error)?: (.*)$", out)
    return {
        "completed": completed,
        "protocol": new.group(1) if completed else None,
        "cipher": new.group(2) if completed else None,
        "group": negotiated_group(out) if completed else None,
        "server_sig": find(r"^Peer signature type: (\S+)", out) if completed else None,
        # OpenSSL prints "Verify return code: 0 (ok)" even when no certificate arrived, so verification
        # is only read after a completed handshake.
        "verified": completed and verify == "OK",
        "verify_message": verify if completed else None,
        "bytes_read": int(rw.group(1)) if rw else None,
        "bytes_written": int(rw.group(2)) if rw else None,
        "certs": PEM.findall(out) if completed else [],
        "error": find(r"^(.*:error:.*)$", out)
        or find(r"^(connect:.*|.*Connection refused.*)$", out),
    }


def failure_reason(h: dict, ev: Evidence) -> tuple[str, str]:
    """(status, note) for a handshake that did not complete."""
    text = (h.get("error") or ev.error or "").lower()
    if (
        "protocol version" in text
        or "no protocols available" in text
        or "unsupported protocol" in text
    ):
        return (
            "unsupported",
            "server only offers protocol versions the scanner refuses (older than TLS 1.2)",
        )
    if ev.error:
        return "unknown", ev.error
    if "refused" in text or "connect:" in text:
        return "unknown", "connection refused"
    return "unknown", f"handshake failed: {h.get('error') or 'no detail'}"


def describe_cert(pem: str) -> dict:
    cert = x509.load_pem_x509_certificate(pem.encode())
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        alg = f"RSA-{key.key_size}"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        alg = f"ECDSA-{CURVES.get(key.curve.name, key.curve.name)}"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        alg = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        alg = "Ed448"
    else:
        alg = type(key).__name__  # unrecognised key type; classifier will say unknown
    oid = cert.signature_algorithm_oid
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []

    def cn(name: x509.Name) -> str | None:
        attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return str(attrs[0].value) if attrs else None

    return {
        "key_algorithm": alg,
        "signature_algorithm": getattr(oid, "_name", None) or oid.dotted_string,
        "subject_cn": cn(cert.subject),
        "issuer_cn": cn(cert.issuer),
        "san": names,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "serial": format(cert.serial_number, "x"),
    }


def _cmd(target: Target, ip: str, ca: str, groups: str | None = None) -> list[str]:
    cmd = ["openssl", "s_client", "-connect", f"{ip}:{target.port}", "-servername", target.name]
    if groups:
        return cmd + ["-groups", groups]
    return cmd + ["-verify_hostname", target.name, "-CAfile", ca, "-showcerts"]


def scan(target: Target, ip: str, ca: str) -> tuple[list[Evidence], list[Observation]]:
    ev = run_probe(target.name, "tls-default", _cmd(target, ip, ca), TIMEOUT)
    h = parse_handshake(ev.output)
    evidence, obs = [ev], []

    def add(function, algorithm, source: Evidence, status="observed", note=None, **params) -> None:
        observe(obs, target.name, "tls", function, algorithm, source.id, status, note, params)

    if not h["completed"]:
        status, note = failure_reason(h, ev)
        for f in MAIN_FUNCTIONS:
            add(f, None, ev, status=status, note=note)
        return evidence, obs

    no_group = {
        "status": "unknown",
        "note": "handshake completed but no key exchange group was reported",
    }
    add("key_exchange", h["group"], ev, protocol=h["protocol"], bytes_read=h["bytes_read"],
        bytes_written=h["bytes_written"], **({} if h["group"] else no_group))  # fmt: skip
    add("server_auth", h["server_sig"], ev)
    if h["certs"]:
        leaf = describe_cert(h["certs"][0])
        add("cert_key", leaf["key_algorithm"], ev, subject_cn=leaf["subject_cn"], san=leaf["san"],
            not_before=leaf["not_before"], not_after=leaf["not_after"], serial=leaf["serial"],
            chain_length=len(h["certs"]), verified=h["verified"], verify_message=h["verify_message"])  # fmt: skip
        # The rest of the chain the server sent (intermediate CAs): who issued whom, for the trust map.
        chain = [{k: c[k] for k in ("subject_cn", "issuer_cn", "key_algorithm", "signature_algorithm")}
                 for c in map(describe_cert, h["certs"][1:])]  # fmt: skip
        add(
            "cert_signature",
            leaf["signature_algorithm"],
            ev,
            issuer_cn=leaf["issuer_cn"],
            chain=chain,
        )
    else:
        for f in ("cert_key", "cert_signature"):
            add(
                f,
                None,
                ev,
                status="unknown",
                note="handshake completed but no certificate was captured",
            )
    add("symmetric", h["cipher"], ev, protocol=h["protocol"])

    accepted, rejected = [], []
    for g in CANDIDATE_GROUPS:
        gev = run_probe(target.name, f"tls-group-{g}", _cmd(target, ip, ca, g), TIMEOUT)
        evidence.append(gev)
        gh = parse_handshake(gev.output)
        if gh["group"] == g:
            accepted.append(g)
            add("key_exchange_supported", g, gev, protocol=gh["protocol"])
        else:
            rejected.append(g)
    obs[0].params |= {"supported_groups": accepted, "rejected_groups": rejected}
    return evidence, obs
