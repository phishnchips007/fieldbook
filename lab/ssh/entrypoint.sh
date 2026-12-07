#!/bin/sh
# Host keys are generated fresh at container start (test-only, never stored in git).
set -eu
if [ "${LEGACY:-0}" = "1" ]; then
  ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key
  cat > /etc/ssh/sshd_config <<CFG
HostKey /etc/ssh/ssh_host_rsa_key
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256
PasswordAuthentication no
KbdInteractiveAuthentication no
CFG
else
  ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
  cat > /etc/ssh/sshd_config <<CFG
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
CFG
fi
exec /usr/sbin/sshd -D -e
