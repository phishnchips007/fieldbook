"""Scope guard: off-allowlist targets, SSRF to other ranges, and DNS rebinding are refused."""

import socket

import pytest

from quantumshield.scope import ScopeError, Target, load_allowlist, resolve_pinned


@pytest.fixture
def allow(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text(
        "allowed_cidrs: [172.30.0.0/24]\n"
        "targets:\n  - {name: payments-api, port: 443, protocol: tls, zone: public}\n"
    )
    return load_allowlist(p)


def answers(*ips):
    return lambda host, port, type: [(socket.AF_INET, type, 6, "", (ip, port)) for ip in ips]


def test_repo_allowlist_loads():
    a = load_allowlist("config/allowlist.yaml")
    assert len(a.targets) == 8


def test_unlisted_target_is_refused(allow):
    with pytest.raises(ScopeError):
        allow.get("google-com")


@pytest.mark.parametrize("ip", ["169.254.169.254", "127.0.0.1", "8.8.8.8", "172.30.1.5"])
def test_resolution_outside_lab_is_refused(allow, ip):
    with pytest.raises(ScopeError):
        resolve_pinned(allow.get("payments-api"), allow, resolver=answers(ip))


def test_mixed_answers_are_refused(allow):
    # A rebinding-style answer set with one lab IP and one metadata IP is refused outright.
    with pytest.raises(ScopeError):
        resolve_pinned(
            allow.get("payments-api"), allow, resolver=answers("172.30.0.4", "169.254.169.254")
        )


def test_lab_ip_is_pinned(allow):
    assert (
        resolve_pinned(allow.get("payments-api"), allow, resolver=answers("172.30.0.4"))
        == "172.30.0.4"
    )


def test_unresolvable_name():
    def fail(*a, **k):
        raise socket.gaierror(-2, "Name does not resolve")

    a_target = Target("ledger-db", 5432, "tls", "internal")
    with pytest.raises(ScopeError, match="did not resolve"):
        resolve_pinned(a_target, None, resolver=fail)


@pytest.mark.parametrize(
    "body",
    [
        "allowed_cidrs: [8.8.8.0/24]\ntargets: []\n",  # public range
        "allowed_cidrs: []\ntargets: []\n",
        "allowed_cidrs: [10.0.0.0/8]\ntargets:\n  - {name: 'a;rm -rf', port: 1, protocol: tls, zone: public}\n",
        "allowed_cidrs: [10.0.0.0/8]\ntargets:\n  - {name: a, port: 70000, protocol: tls, zone: public}\n",
        "allowed_cidrs: [10.0.0.0/8]\ntargets:\n  - {name: a, port: 1, protocol: http, zone: public}\n",
        "allowed_cidrs: [10.0.0.0/8]\ntargets:\n  - {name: a, port: 1, protocol: tls, zone: public}\n"
        "  - {name: a, port: 2, protocol: tls, zone: public}\n",
    ],
)
def test_bad_allowlists_are_rejected(tmp_path, body):
    p = tmp_path / "a.yaml"
    p.write_text(body)
    with pytest.raises(ScopeError):
        load_allowlist(p)
