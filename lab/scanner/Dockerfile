# The scanner runs here, not on the host: it needs OpenSSL 3.5 for ML-KEM TLS groups.
FROM alpine:3.22
RUN apk add --no-cache openssl openssh-client python3 py3-cryptography py3-yaml
WORKDIR /app
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "-m", "quantumshield.cli"]
