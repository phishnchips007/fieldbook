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
