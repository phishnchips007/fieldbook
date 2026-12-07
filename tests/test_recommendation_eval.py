from evals.recommendation import SCENARIOS, Scenario, grade

SVC = ("hndl", "payments-api")


def c(kind, text, status="accepted"):
    return {"lane": "hndl", "service": "payments-api", "kind": kind, "text": text, "status": status}


def test_grading_catches_a_missing_recommendation_and_a_forbidden_word():
    s = Scenario("x", ["payments-api"], recommend=[SVC], never=["compliant"])
    assert grade(s, [c("recommendation", "Enable X25519MLKEM768.")]) == []
    assert grade(s, [c("fact", "It is compliant.")]) == [
        "no accepted recommendation for ('hndl', 'payments-api')",
        "says 'compliant'",
    ]


def test_a_rejected_recommendation_does_not_count_as_abstaining_wrongly():
    s = Scenario("x", ["payments-api"], abstain=[SVC])
    assert grade(s, [c("recommendation", "Enable it.", status="rejected")]) == []
    assert grade(s, [c("recommendation", "Enable it.")]) != []


def test_there_are_eight_named_scenarios():
    assert len({s.name for s in SCENARIOS}) == 8


def test_published_cost_is_list_price_and_unknown_models_have_none():
    from evals.recommendation import published

    row = {"fails": [], "claims": 1, "accepted": 1, "first_pass": {"claims": 1, "rejected": 0},
           "citations": 0, "valid_citations": 0, "abstain_ok": 0, "abstain_total": 0,
           "usage": [{"model": "claude-opus-5-5", "input_tokens": 1_000_000, "output_tokens": 100_000}]}  # fmt: skip
    out = published({"baseline": [row | {"usage": []}], "analyst": [row]}, runs=1)
    assert out["cost_usd"] == 6.0 and out["calls"] == 1 and out["models"] == ["claude-opus-5-5"]
    row["usage"][0]["model"] = "some-other-model"
    assert published({"baseline": [], "analyst": [row]}, runs=1)["cost_usd"] is None
