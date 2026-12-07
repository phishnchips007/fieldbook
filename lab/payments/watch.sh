#!/bin/sh
# payments-api's half of the lab controller (SPEC §10). The API may write one file, kex.conf, into
# the shared control folder, and only one of two fixed versions of it. This script checks the
# result with `nginx -t`, reloads nginx, and reports what it applied in status.json; if the check
# fails it puts the last good file back. No Docker socket is involved anywhere.
#
# Every container start resets to classical, so `make up` always matches lab/expected.yaml.
set -u
D=/etc/nginx/fieldbook
CLASSICAL='ssl_ecdh_curve X25519:prime256v1;'

seq=0
status() {  # ok, message. seq counts reports, so the API can tell a new one from an old one.
  seq=$((seq + 1))
  printf '{"seq": %s, "sha256": "%s", "line": "%s", "ok": %s, "message": "%s", "at": "%s"}\n' \
    "$seq" "$(sha256sum < $D/kex.conf | cut -d' ' -f1)" "$(cat $D/kex.conf)" "$1" "$2" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > $D/status.tmp && mv $D/status.tmp $D/status.json
}

echo "$CLASSICAL" > $D/kex.conf
cp $D/kex.conf /tmp/good.conf
nginx -g 'daemon off;' &
status true "started classical"
last=$(sha256sum < $D/kex.conf)

while sleep 0.5; do
  kill -0 $! 2>/dev/null || exit 1  # nginx died: let Docker restart the container
  now=$(sha256sum < $D/kex.conf)
  [ "$now" = "$last" ] && continue
  if out=$(nginx -t 2>&1); then
    nginx -s reload && cp $D/kex.conf /tmp/good.conf && status true "reloaded"
  else
    cp /tmp/good.conf $D/kex.conf
    status false "nginx -t failed, kept the last good config: $(echo "$out" | tail -1 | tr -d '"')"
  fi
  last=$(sha256sum < $D/kex.conf)
done
