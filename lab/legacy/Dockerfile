# legacy-reports speaks only TLS 1.0 at security level 0: a configuration a modern
# scanner refuses to complete. QuantumShield must report this as unsupported, not as a pass.
FROM alpine:3.22
RUN apk add --no-cache openssl
USER nobody
ENTRYPOINT ["openssl", "s_server", "-accept", "8443", "-tls1", "-cipher", "DEFAULT:@SECLEVEL=0", \
  "-cert", "/pki/legacy-reports.crt", "-key", "/pki/legacy-reports.key", "-www", "-quiet"]
