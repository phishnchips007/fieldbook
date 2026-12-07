"""Scope guard: the only way a target becomes probeable.

Targets come solely from the allowlist file. Each name is resolved ONCE, the address must sit inside
an allowed CIDR, and probes then connect to that pinned IP. That blocks a name that later re-resolves
somewhere else (DNS rebinding) and any attempt to reach hosts outside the lab (SSRF).
"""

import ipaddress
import re
import socket
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_ALLOWLIST = "config/allowlist.yaml"
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
PROTOCOLS = {"tls", "ssh"}
ZONES = {"public", "internal"}


class ScopeError(ValueError):
    """A target or allowlist entry that must not be probed."""


@dataclass(frozen=True)
class Target:
    name: str
    port: int
    protocol: str
    zone: str


@dataclass(frozen=True)
class Allowlist:
    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    targets: tuple[Target, ...]

    def get(self, name: str) -> Target:
        for t in self.targets:
            if t.name == name:
                return t
        raise ScopeError(f"{name!r} is not in the allowlist")


def load_allowlist(path: str | Path) -> Allowlist:
    data = yaml.safe_load(Path(path).read_text()) or {}
    cidrs = []
    for c in data.get("allowed_cidrs") or []:
        net = ipaddress.ip_network(c, strict=True)
        if not net.is_private:
            raise ScopeError(f"allowed CIDR {c} is not a private range")
        cidrs.append(net)
    if not cidrs:
        raise ScopeError("allowlist has no allowed_cidrs")
    targets, seen = [], set()
    for raw in data.get("targets") or []:
        t = Target(
            name=str(raw.get("name", "")),
            port=raw.get("port"),
            protocol=raw.get("protocol"),
            zone=raw.get("zone"),
        )
        if not NAME.match(t.name):
            raise ScopeError(f"invalid target name {t.name!r}")
        if not isinstance(t.port, int) or not 1 <= t.port <= 65535:
            raise ScopeError(f"{t.name}: invalid port {t.port!r}")
        if t.protocol not in PROTOCOLS:
            raise ScopeError(f"{t.name}: protocol must be one of {sorted(PROTOCOLS)}")
        if t.zone not in ZONES:
            raise ScopeError(f"{t.name}: zone must be one of {sorted(ZONES)}")
        if t.name in seen:
            raise ScopeError(f"duplicate target {t.name}")
        seen.add(t.name)
        targets.append(t)
    return Allowlist(tuple(cidrs), tuple(targets))


def resolve_pinned(target: Target, allow: Allowlist, resolver=socket.getaddrinfo) -> str:
    """Resolve once and return the single IP to connect to, or raise ScopeError."""
    try:
        infos = resolver(target.name, target.port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ScopeError(f"{target.name} did not resolve: {e.strerror}") from e
    ips = {info[4][0] for info in infos}
    outside = [ip for ip in ips if not any(ipaddress.ip_address(ip) in n for n in allow.cidrs)]
    if outside:
        # Any out-of-range answer refuses the whole target, even if another answer is in range.
        raise ScopeError(f"{target.name} resolved outside the allowed ranges: {sorted(outside)}")
    return sorted(ips)[0]
