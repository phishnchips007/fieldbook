"""The topology map: observed trust edges from certificate chains, declared edges from assets.yaml."""

from fieldbook.topology import topology


def _scan():
    sig = lambda target, issuer, chain: {  # noqa: E731
        "id": f"ob-{target}-sig", "target": target, "function": "cert_signature",
        "algorithm": "ecdsa-with-SHA384", "evidence_id": f"ev-{target}", "status": "observed",
        "classification": "quantum-vulnerable", "rule": "SIG-CLASSICAL",
        "params": {"issuer_cn": issuer, "chain": chain}}  # fmt: skip
    inter = {"subject_cn": "Internal CA", "issuer_cn": "Root CA", "key_algorithm": "ECDSA-P-384",
             "signature_algorithm": "sha256WithRSAEncryption"}  # fmt: skip
    kex = {"id": "ob-a-kex", "target": "a", "function": "key_exchange", "algorithm": "X25519MLKEM768",
           "evidence_id": "ev-a", "status": "observed", "classification": "hybrid-pq"}  # fmt: skip
    return {
        "targets": [{"name": "a", "zone": "public", "protocol": "tls"},
                    {"name": "b", "zone": "internal", "protocol": "tls"}],
        "observations": [kex, sig("a", "Internal CA", [inter]), sig("b", "Internal CA", [inter])],
    }  # fmt: skip


def test_trust_edges_come_from_the_chain_and_link_to_evidence():
    t = topology(_scan(), {}, "assets.yaml")
    edges = {(e["source"], e["target"]): e for e in t["edges"]}
    assert set(edges) == {
        ("ca:Internal CA", "a"),
        ("ca:Internal CA", "b"),
        ("ca:Root CA", "ca:Internal CA"),
    }
    assert edges[("ca:Internal CA", "a")]["provenance"] == "observed"
    assert edges[("ca:Internal CA", "a")]["evidence_id"] == "ev-a"
    nodes = {n["id"]: n for n in t["nodes"]}
    assert nodes["ca:Internal CA"]["lanes"]["auth"]["class"] == "quantum-vulnerable"
    assert (
        nodes["ca:Root CA"]["key_algorithm"] is None
    )  # the root's key was never sent: not guessed


def test_node_colour_is_the_worst_class_in_each_lane():
    nodes = {n["id"]: n for n in topology(_scan(), {}, "assets.yaml")["nodes"]}
    assert nodes["a"]["lanes"]["hndl"] == {"class": "hybrid-pq", "observation_id": "ob-a-kex"}
    assert nodes["a"]["lanes"]["auth"]["class"] == "quantum-vulnerable"
    assert nodes["b"]["lanes"]["hndl"] is None  # nothing observed is not a pass, and not a colour


def test_declared_edges_are_labelled_and_unscanned_services_are_drawn_not_scanned():
    t = topology(_scan(), {"a": {"depends_on": ["b", "ledger"]}}, "lab/assets.yaml")
    declared = [e for e in t["edges"] if e["provenance"] == "declared"]
    assert {(e["source"], e["target"]) for e in declared} == {("a", "b"), ("a", "ledger")}
    assert all(e["ref"] == "lab/assets.yaml" for e in declared)
    assert {n["id"]: n["kind"] for n in t["nodes"]}["ledger"] == "declared"


def test_groups_a_server_merely_accepts_do_not_colour_the_key_exchange_lane():
    s = _scan()
    s["observations"].append({"id": "ob-a-sup", "target": "a", "function": "key_exchange_supported",
                              "algorithm": "X25519", "evidence_id": "ev-a", "status": "observed",
                              "classification": "quantum-vulnerable"})  # fmt: skip
    nodes = {n["id"]: n for n in topology(s, {}, "assets.yaml")["nodes"]}
    assert nodes["a"]["lanes"]["hndl"]["class"] == "hybrid-pq"
