from fieldbook.prioritize import prioritize


def scan(kex="quantum-vulnerable", auth="quantum-vulnerable", zone="public"):
    return {
        "targets": [{"name": "svc", "zone": zone, "protocol": "tls"}],
        "observations": [
            {"id": "k", "target": "svc", "function": "key_exchange", "classification": kex, "algorithm": "X25519"},
            {"id": "a", "target": "svc", "function": "server_auth", "classification": auth, "algorithm": "rsa_pss_rsae_sha256"},
        ],
    }  # fmt: skip


HIGH = {"svc": {"sensitivity": "high", "secrecy_years": 10, "criticality": "high"}}


def lanes(items):
    return {i.lane: (i.tier, i.rule) for i in items}


def test_public_long_lived_sensitive_data_ranks_first_in_both_lanes():
    assert lanes(prioritize(scan(), HIGH)) == {
        "hndl": ("first", "HNDL-1"),
        "auth": ("first", "AUTH-1"),
    }


def test_hybrid_key_exchange_leaves_the_hndl_lane_but_not_the_auth_lane():
    assert lanes(prioritize(scan(kex="hybrid-pq"), HIGH)) == {"auth": ("first", "AUTH-1")}


def test_missing_context_is_needs_input_never_a_guess():
    assert lanes(prioritize(scan(), {})) == {
        "hndl": ("needs-input", "HNDL-CONTEXT"),
        "auth": ("needs-input", "AUTH-CONTEXT"),
    }


def test_unobserved_crypto_is_investigate_not_safe():
    items = prioritize(scan(kex="unknown", auth="unknown"), HIGH)
    assert lanes(items) == {
        "hndl": ("investigate", "HNDL-UNSEEN"),
        "auth": ("investigate", "AUTH-UNSEEN"),
    }


def test_every_input_says_where_it_came_from():
    hndl = next(i for i in prioritize(scan(), {"svc": {"sensitivity": "high"}}) if i.lane == "hndl")
    assert {i.name: i.source for i in hndl.inputs} == {
        "key_exchange": "observed", "exposure": "observed", "sensitivity": "declared", "secrecy_years": "missing"}  # fmt: skip
