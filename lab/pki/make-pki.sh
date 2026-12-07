#!/bin/sh
# Generates TEST-ONLY lab certificates. Runs inside alpine:3.22 (OpenSSL 3.5) via `make pki`.
# Output goes to lab/pki/out/, which is git-ignored. Never use these anywhere but the local lab.
set -eu
OUT=/pki/out
mkdir -p "$OUT" && cd "$OUT"
[ -f ca.crt ] && { echo "pki exists; run 'make pki-clean' to regenerate"; exit 0; }

# Lab root CA: RSA-4096 (classical, like most real internal CAs). Only ca.crt is given to the scanner.
openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 365 \
  -keyout ca.key -out ca.crt -subj "/O=Fieldbook Lab/CN=Fieldbook Lab Test CA" 2>/dev/null

# Two intermediate CAs, so the topology map has a real trust tree: every certificate below one
# depends on it, and signature migration has to start at the top. Different key types on purpose.
inter() { # name cn keyspec...
  name=$1; cn=$2; shift 2
  openssl req -new -newkey "$@" -nodes -keyout "$name.key" -out "$name.csr" \
    -subj "/O=Fieldbook Lab/CN=$cn" 2>/dev/null
  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 \
    -days 180 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm "$name.csr" "$name.ext"
}
inter public-ca   "Fieldbook Lab Public CA"   rsa:3072
inter internal-ca "Fieldbook Lab Internal CA" ec -pkeyopt ec_paramgen_curve:P-384

leaf() { # name issuer keyspec...  (the .crt holds the leaf then its intermediate, as servers send it)
  name=$1; ca=$2; shift 2
  openssl req -new -newkey "$@" -nodes -keyout "$name.key" -out "$name.csr" \
    -subj "/O=Fieldbook Lab/CN=$name" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -sha384 \
    -days 90 -extfile "$name.ext" -out "$name.leaf" 2>/dev/null
  cat "$name.leaf" "$ca.crt" > "$name.crt"
  rm "$name.csr" "$name.ext" "$name.leaf"
}

leaf edge-gateway   public-ca   ec -pkeyopt ec_paramgen_curve:P-256
leaf payments-api   public-ca   rsa:2048
leaf auth-service   internal-ca rsa:3072
leaf internal-api   internal-ca rsa:2048
leaf legacy-reports internal-ca rsa:2048

chmod 644 ./*.key  # lab containers run as different users; test keys only
echo "lab pki written to lab/pki/out"
