"""Scanner registry. A scanner is `scan(target, ip, ca) -> (evidence, observations)`.
Adding a protocol means adding a module and one line here (the open-source extension point)."""

from fieldbook.scanners import ssh, tls

SCANNERS = {"tls": tls.scan, "ssh": ssh.scan}
