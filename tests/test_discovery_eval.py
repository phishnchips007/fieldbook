"""The eval must catch errors, not just pass: feed it a corrupted scan."""

import copy
from pathlib import Path

import yaml

from evals.discovery import evaluate

EXPECTED = yaml.safe_load(Path("lab/expected.yaml").read_text())


def obs(target, function, algorithm, cls):
    return {"target": target, "function": function, "algorithm": algorithm, "classification": cls}


SCAN = {
    "targets": [{"name": "payments-api"}, {"name": "ledger-db"}],
    "observations": [
        obs("payments-api", "key_exchange", "X25519", "quantum-vulnerable"),
        obs("ledger-db", "key_exchange", None, "unknown"),
    ],
}
EXP = {"targets": {
    "payments-api": {"key_exchange": EXPECTED["targets"]["payments-api"]["key_exchange"]},
    "ledger-db": {"key_exchange": EXPECTED["targets"]["ledger-db"]["key_exchange"]},
}}  # fmt: skip


def test_clean_scan_passes():
    counts, problems = evaluate(SCAN, EXP)
    assert not problems and counts["correct"] == 1 and counts["unknown_ok"] == 1


def test_wrong_value_and_unknown_reported_as_pass_are_caught():
    bad = copy.deepcopy(SCAN)
    bad["observations"][0]["algorithm"] = "X25519MLKEM768"
    bad["observations"][0]["classification"] = "hybrid-pq"
    bad["observations"][1] |= {"algorithm": "X25519", "classification": "quantum-vulnerable"}
    counts, problems = evaluate(bad, EXP)
    assert counts["wrong"] == 1 and counts["unknown_as_pass"] == 1 and len(problems) == 2
