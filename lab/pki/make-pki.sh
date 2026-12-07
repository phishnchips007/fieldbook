#!/bin/sh
# Generates TEST-ONLY lab certificates. Runs inside alpine:3.22 (OpenSSL 3.5) via `make pki`.
# Output goes to lab/pki/out/, which is git-ignored. Never use these anywhere but the local lab.
set -eu
OUT=/pki/out
mkdir -p "$OUT" && cd "$OUT"
[ -f ca.crt ] && { echo "pki exists; run 'make pki-clean' to regenerate"; exit 0; }

# Lab root CA: RSA-4096 (classical, like most real internal CAs)
openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 365 \
  -keyout ca.key -out ca.crt -subj "/O=QuantumShield Lab/CN=QuantumShield Lab Test CA" 2>/dev/null

leaf() { # name keyspec...
  name=$1; shift
  openssl req -new -newkey "$@" -nodes -keyout "$name.key" -out "$name.csr" \
    -subj "/O=QuantumShield Lab/CN=$name" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 \
    -days 90 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm "$name.csr" "$name.ext"
}

leaf edge-gateway   ec -pkeyopt ec_paramgen_curve:P-256
leaf payments-api   rsa:2048
leaf auth-service   rsa:3072
leaf internal-api   rsa:2048
leaf legacy-reports rsa:2048

chmod 644 ./*.key  # lab containers run as different users; test keys only
echo "lab pki written to lab/pki/out"
