import json
from pathlib import Path

import pytest

from fieldbook.agents.baseline import baseline
from fieldbook.agents.claims import Claim, review, validate
from fieldbook.prioritize import load_assets, prioritize

OBS = {
    "k": {"id": "k", "algorithm": "X25519", "params": {}},
    "h": {"id": "h", "algorithm": "X25519MLKEM768", "params": {}},
}
CHUNKS = {
    "c1": {
        "id": "c1",
        "text": "OpenSSL 3.5 adds the X25519MLKEM768 hybrid group to the default TLS key shares.",
    }
}


def problems(text, kind="fact", obs=("k",), cites=(), quotes=()):
    return validate(Claim("x", text, kind, list(obs), list(cites), list(quotes)), OBS, CHUNKS)


def test_a_grounded_fact_is_accepted():
    assert problems("payments-api negotiated X25519.") == []


def test_naming_a_value_the_cited_observation_lacks_is_rejected():
    assert problems("payments-api negotiated X25519MLKEM768.") == [
        "names X25519MLKEM768, which nothing it cites contains"
    ]


def test_classical_name_inside_a_hybrid_name_does_not_count_as_support():
    assert problems("It negotiated X25519.", obs=("h",)) == [
        "names X25519, which nothing it cites contains"
    ]


def test_a_standards_passage_can_support_a_recommended_value():
    assert (
        problems("Enable X25519MLKEM768 alongside X25519.", "recommendation", cites=("c1",)) == []
    )


def test_recommendation_needs_both_an_observation_and_a_passage():
    assert "a recommendation must cite an observation and a standards passage" in problems(
        "Enable it.", "recommendation"
    )


def test_unknown_ids_and_invented_quotes_are_rejected():
    p = problems(
        "See the notes.", obs=("nope",), cites=("c1",), quotes=("adds ML-KEM to everything",)
    )
    assert "cites unknown observation nope" in p
    assert any(m.startswith("quote not found") for m in p)


def test_quotes_match_across_whitespace():
    assert (
        problems(
            "Quoted.",
            "inference",
            cites=("c1",),
            quotes=("adds the  X25519MLKEM768\nhybrid group",),
        )
        == []
    )


@pytest.mark.parametrize("text", [
    "This service is now quantum-safe.", "The deployment is compliant.", "Traffic is fully protected.",
    "RSA is broken.", "There is a 30% chance this is cracked.", "The probability of compromise within 5 years is low.",
])  # fmt: skip
def test_forbidden_wording_is_rejected(text):
    assert any(m.startswith("forbidden wording") for m in problems(text, "inference", obs=()))


def test_baseline_report_on_a_real_scan_is_fully_accepted():
    scan = json.loads(Path("tests/fixtures/scan.json").read_text())
    items = prioritize(scan, load_assets("lab/assets.yaml"))
    reviewed = review(baseline(scan, items), {o["id"]: o for o in scan["observations"]}, {})
    assert reviewed and all(c["status"] == "accepted" for c in reviewed), [
        c for c in reviewed if c["problems"]
    ]
    assert {c["kind"] for c in reviewed} >= {"fact", "inference", "uncertainty"}


def test_a_group_the_server_refused_does_not_support_a_claim():
    obs = {"k": {"id": "k", "algorithm": "X25519", "params": {"rejected_groups": ["X448"]}}}
    claim = Claim("x", "The server negotiated X448.", "fact", ["k"])
    (problem,) = validate(claim, obs, {})
    assert problem.startswith("names X448, which the cited evidence shows only as refused")


REFUSED = {"k": {"id": "k", "algorithm": "X25519", "params": {"supported_groups": ["X25519", "P-256"],
                 "rejected_groups": ["X448", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512"]}}}  # fmt: skip


@pytest.mark.parametrize("text", [
    "payments-api negotiated X25519 and rejected the hybrid group X25519MLKEM768.",
    "It rejected every hybrid group tested, including X25519MLKEM768.",
    "X448 was refused by the server.",
    "The server does not support X448; it negotiated X25519.",
    "It rejected the hybrid groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512 and X448.",
    "When offered the hybrid groups X25519MLKEM768 and X448, the server refused both.",
    "Both X448 and X25519MLKEM768 were rejected.",
    "It rejected every hybrid group that was offered, including X25519MLKEM768.",
])  # fmt: skip
def test_a_sentence_that_says_a_group_was_refused_is_supported_by_the_refusal(text):
    assert validate(Claim("x", text, "fact", ["k"]), REFUSED, {}) == []


@pytest.mark.parametrize("text", [
    "The server did not reject X448.",                   # negated refusal: says it was accepted
    "The server rejected X25519 and negotiated X448.",   # a choice verb between: X448 was used
    "The server negotiated X448 and rejected it.",       # the mention itself is not a refusal
    "It rejected the old groups. It prefers X448.",      # refusal is in another sentence
    "X448 was not rejected.",
    "The server rejected X25519 but chose X448.",          # "but" turns the sentence
    "The server accepted X448 and rejected P-256.",        # chosen before, refusal is for another
    "The server offers X448; when offered P-256 it refused.",
    "The server prefers X448, then rejected the rest.",
])  # fmt: skip
def test_a_refused_group_never_supports_a_sentence_saying_it_was_used(text):
    (problem,) = validate(Claim("x", text, "fact", ["k"]), REFUSED, {})
    assert problem.startswith("names X448, which the cited evidence shows only as refused")


def test_a_refusal_must_be_in_the_evidence_the_claim_cites():
    claim = Claim("x", "The server rejected X448.", "fact", [])
    assert validate(claim, REFUSED, {}) == ["names X448, which nothing it cites contains",
                                            "a fact must cite at least one observation"]  # fmt: skip


def test_no_recommendation_for_a_service_that_could_not_be_observed():
    c = Claim("x", "Fix name resolution and rescan.", "recommendation", ["k"], ["c1"],
              lane="hndl", service="ledger-db")  # fmt: skip
    unseen = frozenset({("hndl", "ledger-db")})
    assert validate(c, OBS, CHUNKS) == []
    assert "could not be observed" in validate(c, OBS, CHUNKS, unseen)[0]
    # The same next step, written as an uncertainty, is the honest answer and passes.
    c.kind = "uncertainty"
    assert validate(c, OBS, CHUNKS, unseen) == []
