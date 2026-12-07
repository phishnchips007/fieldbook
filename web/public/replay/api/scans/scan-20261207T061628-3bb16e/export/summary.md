# Fieldbook survey scan-20261207T061628-3bb16e

Surveyed 2026-12-07 06:16 UTC · 8 services · openssh OpenSSH_10.0p2, OpenSSL 3.5.10 1 Dec 2026, openssl OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026), fieldbook 0.1.0

Evidence-first: every finding below comes from a handshake Fieldbook made and kept. Unknown and unsupported are never a pass.

## What was found

| Class | Observations |
|---|---|
| Quantum-vulnerable | 17 |
| Hybrid post-quantum | 3 |
| Symmetric: review | 6 |
| Unknown | 5 |
| Unsupported | 5 |

## Services

| Service | Zone | Key exchange | Authentication | Certificate key |
|---|---|---|---|---|
| bastion | public | mlkem768x25519-sha256 (hybrid post-quantum) | ssh-ed25519 (quantum-vulnerable) | – |
| edge-gateway | public | X25519MLKEM768 (hybrid post-quantum) | ecdsa_secp256r1_sha256 (quantum-vulnerable) | ECDSA-P-256 (quantum-vulnerable) |
| payments-api | public | X25519 (quantum-vulnerable) | rsa_pss_rsae_sha256 (quantum-vulnerable) | RSA-2048 (quantum-vulnerable) |
| auth-service | internal | X25519MLKEM768 (hybrid post-quantum) | rsa_pss_rsae_sha256 (quantum-vulnerable) | RSA-3072 (quantum-vulnerable) |
| internal-api | internal | P-256 (quantum-vulnerable) | rsa_pss_rsae_sha256 (quantum-vulnerable) | RSA-2048 (quantum-vulnerable) |
| ledger-db | internal | unknown (unknown) | unknown (unknown) | unknown (unknown) |
| legacy-reports | internal | unsupported (unsupported) | unsupported (unsupported) | unsupported (unsupported) |
| old-bastion | internal | curve25519-sha256 (quantum-vulnerable) | rsa-sha2-512 (quantum-vulnerable) | – |

## Migration plan

Written by the AI analyst (every sentence checked by the validator). Rejected sentences are kept and marked.

### Key exchange (harvest now, decrypt later)

**payments-api**: first (rule HNDL-1: Public, highly sensitive data that must stay secret 5+ years, protected by classical key exchange)

- Fact: Payments-api negotiated X25519 over TLSv1.3 and supports only X25519 and P-256; the scan found that it rejected every hybrid post-quantum group it tested.
- Inference: Payments-api is public and carries high-sensitivity data that must stay secret for 10 years, yet its traffic uses only classical key exchange. Recorded traffic is therefore exposed to later decryption, which is why rule HNDL-1 ranks it first. [openssh-pq#4]
- Recommendation: Since payments-api already speaks TLSv1.3, enable the X25519MLKEM768 hybrid group and prefer it, keeping X25519 as a fallback. The group is defined in an IETF draft that marks it Recommended. [tls-ecdhe-mlkem#17] [tls-ecdhe-mlkem#6] [openssl-3.5#13]
- Uncertainty: The scan does not show which TLS library or version payments-api runs. Whether enabling X25519MLKEM768 needs only a configuration change or a library upgrade, such as OpenSSL 3.5, is unknown. [openssl-3.5#13]

**internal-api**: soon (rule HNDL-2: Sensitive or long-lived data protected by classical key exchange)

- Fact: Internal-api negotiated P-256 over TLSv1.2 and supports only P-256; the scan found that it rejected every hybrid post-quantum group it tested.
- Inference: Internal-api holds moderate-sensitivity data with a 5-year secrecy need behind classical key exchange, so rule HNDL-2 ranks it 'soon'. Because it uses TLSv1.2, it cannot use hybrid groups, which exist only in TLS 1.3. [tls-ecdhe-mlkem#6]
- Recommendation: Enable TLS 1.3 on internal-api first, then offer the X25519MLKEM768 hybrid group from the IETF draft, keeping P-256 as a fallback. [tls-ecdhe-mlkem#6] [tls-ecdhe-mlkem#17]

**ledger-db**: investigate (rule HNDL-UNSEEN: Key exchange could not be observed, so exposure is unknown, not safe)

- Fact: Ledger-db's key exchange could not be observed because the name ledger-db did not resolve.
- Uncertainty: Ledger-db's key exchange is unknown, not safe, and its data is declared high sensitivity with 10 years of secrecy. Next step: fix name resolution for ledger-db and scan again.

**legacy-reports**: investigate (rule HNDL-UNSEEN: Key exchange could not be observed, so exposure is unknown, not safe)

- Fact: Legacy-reports' key exchange could not be observed because the server only offers protocol versions older than TLS 1.2, which the scanner refuses.
- Uncertainty: Legacy-reports' key exchange is unknown, which is not a pass, for high-sensitivity data with 7 years of secrecy. Next step: inspect it with a tool allowed to use older protocols, or read its server configuration, then reassess.

**old-bastion**: needs-input (rule HNDL-CONTEXT: Classical key exchange, but sensitivity or secrecy lifetime is not declared)

- Fact: Old-bastion runs OpenSSH_10.0, negotiated curve25519-sha256, and offers only curve25519-sha256 and ecdh-sha2-nistp256, with no hybrid key exchange.
- Inference: OpenSSH 10.0 supports mlkem768x25519-sha256, so its absence suggests the KexAlgorithms setting has disabled it. [openssh-pq#4]
- Recommendation: Review old-bastion's KexAlgorithms setting and re-enable mlkem768x25519-sha256, keeping curve25519-sha256 as a fallback. [openssh-pq#4] [openssh-pq#1]
- Uncertainty: Old-bastion's data sensitivity and secrecy lifetime are not declared, so its urgency cannot be ranked. Next step: declare both in lab/assets.yaml.

### Authentication

**bastion**: first (rule AUTH-1: Public, business-critical service that proves its identity with classical signatures)

- Fact: The bastion SSH server presents an ssh-ed25519 host key, which the scan classifies as quantum-vulnerable.
- Inference: Bastion is public and declared high criticality, and it proves its identity with a classical EdDSA host key, which NIST lists among signature algorithms vulnerable to Shor's Algorithm. That is why rule AUTH-1 ranks it first. [ir-8547#12]
- Uncertainty: None of the provided passages names a post-quantum SSH host key algorithm or says when OpenSSH will support one, so no specific host key replacement can be recommended yet. Next step: obtain OpenSSH guidance on post-quantum host keys. The OpenSSH FAQ excerpt stops at the signature question without answering it. [openssh-pq#4]

**edge-gateway**: first (rule AUTH-1: Public, business-critical service that proves its identity with classical signatures)

- Fact: Edge-gateway serves a verified certificate with an ECDSA-P-256 key, signs the handshake with ecdsa_secp256r1_sha256, and its certificate is signed with sha384WithRSAEncryption by the Fieldbook Lab Public CA. The scan classifies all three as quantum-vulnerable.
- Inference: Edge-gateway is public and declared high criticality, and both its own key and its issuing CA signature are classical. Under rule AUTH-1 it is a first-tier migration item, and the change depends on the public CA as well as on the server.
- Recommendation: Plan to replace the ECDSA-P-256 certificate with an ML-DSA certificate, issued by a CA that signs with ML-DSA or through a PQ/T hybrid certificate chain, and begin by asking the Fieldbook Lab Public CA about issuance. [fips-204#15] [rfc-9794#29]
- Uncertainty: The provided passages do not cover TLS client support for ML-DSA certificates, or whether the public CA can issue them. Deployment timing therefore cannot be judged from this evidence. [fips-204#15]

**payments-api**: first (rule AUTH-1: Public, business-critical service that proves its identity with classical signatures)

- Fact: Payments-api serves a verified certificate with an RSA-2048 key, signs the handshake with rsa_pss_rsae_sha256, and its certificate is signed with sha384WithRSAEncryption by the Fieldbook Lab Public CA. The scan classifies all three as quantum-vulnerable.
- Inference: Payments-api is public and declared high criticality, and it authenticates with RSA, which NIST lists as vulnerable to Shor's Algorithm. That is why rule AUTH-1 ranks it first. [ir-8547#12]
- Recommendation: Plan to replace the RSA-2048 certificate with an ML-DSA certificate chain, or a PQ/T hybrid certificate chain, issued by the Fieldbook Lab Public CA. [fips-204#15] [rfc-9794#29]
- Uncertainty: The passages do not show whether payments-api clients or the public CA support ML-DSA certificates today, so the rollout schedule is unknown. [fips-204#15]

**auth-service**: soon (rule AUTH-2: Public or business-critical service with classical authentication)

- Fact: Auth-service serves a verified certificate with an RSA-3072 key, signs the handshake with rsa_pss_rsae_sha256, and its certificate is signed with ecdsa-with-SHA384 by the Fieldbook Lab Internal CA. The scan classifies all three as quantum-vulnerable.
- Inference: Auth-service is internal but declared high criticality, and its authentication is classical. That is why rule AUTH-2 ranks it 'soon' rather than first.
- Recommendation: Because the issuer is an internal CA under your control, plan to add ML-DSA issuance there and move auth-service from its RSA-3072 certificate to an ML-DSA or PQ/T hybrid certificate chain. [fips-204#15] [rfc-9794#29]

**internal-api**: plan (rule AUTH-3: Internal, lower-criticality service with classical authentication)

- Fact: Internal-api serves a verified certificate with an RSA-2048 key, signs the handshake with rsa_pss_rsae_sha256, and its certificate is signed with ecdsa-with-SHA384 by the Fieldbook Lab Internal CA.
- Inference: Internal-api is internal and declared moderate criticality with classical authentication. Rule AUTH-3 therefore places it in the 'plan' tier.
- Recommendation: Include internal-api in the internal CA's later ML-DSA rollout, replacing its RSA-2048 certificate after the higher-tier services. [fips-204#15]

**ledger-db**: investigate (rule AUTH-UNSEEN: Authentication could not be observed)

- Fact: The scan could not observe ledger-db's certificate or server authentication because the name ledger-db did not resolve.
- Uncertainty: Ledger-db's authentication cryptography is unknown, which is not a pass, and the service is declared high criticality. Next step: fix name resolution for ledger-db and scan again.

**legacy-reports**: investigate (rule AUTH-UNSEEN: Authentication could not be observed)

- Fact: The scan could not read legacy-reports' certificate because the server only offers protocol versions older than TLS 1.2, which the scanner refuses.
- Uncertainty: Legacy-reports' authentication is unknown, and unsupported is not a pass. Next step: inspect its certificate with a tool permitted to speak older protocols, or read its server configuration directly, then reassess.

**old-bastion**: needs-input (rule AUTH-CONTEXT: Classical authentication, but criticality is not declared)

- Fact: Old-bastion presents an ssh-rsa host key used with rsa-sha2-512 signatures, which the scan classifies as quantum-vulnerable.
- Uncertainty: Old-bastion's criticality is not declared, so it cannot be tiered, and no provided passage names a post-quantum SSH host key to move to. Next step: declare its criticality in lab/assets.yaml.

### Sources

- [fips-204#15] NIST, FIPS 204: Module-Lattice-Based Digital Signature Standard, 1.1 Purpose and Scope. https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
- [ir-8547#12] NIST, NIST IR 8547: Transition to Post-Quantum Cryptography Standards, 2.1.1. Digital Signature Algorithms. https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- [openssh-pq#1] OpenSSH, OpenSSH: Post-quantum cryptography, Front matter. https://www.openssh.com/pq.html
- [openssh-pq#4] OpenSSH, OpenSSH: Post-quantum cryptography, FAQ. https://www.openssh.com/pq.html
- [openssl-3.5#13] OpenSSL, OpenSSL 3.5 release notes, Major changes between OpenSSL 3.4 and OpenSSL 3.5.0 [8 Apr 2025]. https://openssl-library.org/news/openssl-3.5-notes/
- [rfc-9794#29] IETF, RFC 9794: Terminology for Post-Quantum Traditional Hybrid Schemes, 6.  Certificates. https://www.rfc-editor.org/rfc/rfc9794.txt
- [tls-ecdhe-mlkem#17] IETF, Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLS 1.3 (draft), 7.1. X25519MLKEM768. https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem
- [tls-ecdhe-mlkem#6] IETF, Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLS 1.3 (draft), 2. Motivation. https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem

## Verification lab (latest change)

Change `ssl_ecdh_curve X25519:prime256v1;` → `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` on payments-api, approved by the project owner at 2026-12-07T08:41. Rescan negotiated **X25519MLKEM768**. State now: rolled-back.

Handshake time, median of 500 each in 5 alternating rounds: classical 1.26 ms, hybrid 1.71 ms; hybrid was slower in 5 of 5 rounds. Measured on one machine, where repeated runs have landed on both sides of zero: the bytes on the wire are the cost that repeats.

| Client | Negotiated after |
|---|---|
| OpenSSL 3.5 s_client (OpenSSL 3.5.10 1 Dec 2026) | X25519MLKEM768 |
| OpenSSL 3.0 s_client (OpenSSL 3.0.19 27 Jan 2026) | X25519 |
| Go (go1.25.14) | X25519MLKEM768 |
| Python (Python 3.12.16 OpenSSL 3.5.10 1 Dec 2026) | X25519MLKEM768 |
| curl (curl 8.14.1 (aarch64-alpine-linux-musl) libcurl/8.14.1 OpenSSL/3.5.10) | X25519MLKEM768 |

Still classical:

- Certificate key remains RSA-2048 (quantum-vulnerable).
- Certificate signature remains sha384WithRSAEncryption (quantum-vulnerable).
- The issuing CA, Fieldbook Lab Public CA, uses RSA-3072 and signs with sha256WithRSAEncryption.
- OpenSSL 3.0 s_client (OpenSSL 3.0.19 27 Jan 2026) still negotiated X25519, a classical group.

## Not observed

- ledger-db · cert key: unknown. ledger-db did not resolve: Name does not resolve
- ledger-db · cert signature: unknown. ledger-db did not resolve: Name does not resolve
- ledger-db · key exchange: unknown. ledger-db did not resolve: Name does not resolve
- ledger-db · server auth: unknown. ledger-db did not resolve: Name does not resolve
- ledger-db · symmetric: unknown. ledger-db did not resolve: Name does not resolve
- legacy-reports · cert key: unsupported. server only offers protocol versions the scanner refuses (older than TLS 1.2)
- legacy-reports · cert signature: unsupported. server only offers protocol versions the scanner refuses (older than TLS 1.2)
- legacy-reports · key exchange: unsupported. server only offers protocol versions the scanner refuses (older than TLS 1.2)
- legacy-reports · server auth: unsupported. server only offers protocol versions the scanner refuses (older than TLS 1.2)
- legacy-reports · symmetric: unsupported. server only offers protocol versions the scanner refuses (older than TLS 1.2)

---

Classes follow the rules in Fieldbook's classification table; priorities follow its published rules. No score or probability of compromise is given. This report does not state that anything is safe against quantum attacks, only what was observed and what changes are recommended.
