"""The multi-agent analyst with a scripted model: no network, no cost."""

import threading
import time

from fieldbook.agents.reasoner import ReasonerError, Usage
from fieldbook.agents.team import Budget, analyse_team
from fieldbook.prioritize import load_assets, prioritize
from tests.test_analyst import PASSAGE, claim

FOUR = ("payments-api", "auth-service", "edge-gateway", "internal-api")


class PerService:
    """Answers by the service the schema allows, so parallel workers can't take each other's
    answers. `fail` services raise; `wait` seconds pass in every call."""

    def __init__(self, answers=None, fail=(), wait=0.0):
        self.answers, self.fail, self.wait = answers or {}, set(fail), wait
        self.prompts, self.lock, self.live, self.peak = {}, threading.Lock(), 0, 0

    def structured(self, system, user, schema):
        (svc,) = schema["properties"]["claims"]["items"]["properties"]["service"]["enum"]
        with self.lock:
            self.prompts.setdefault(svc, []).append(user)
            self.live += 1
            self.peak = max(self.peak, self.live)
        time.sleep(self.wait)
        with self.lock:
            self.live -= 1
        if svc in self.fail:
            raise ReasonerError("APITimeoutError: Request timed out.")
        queue = self.answers.get(svc, [])
        out = queue.pop(0) if queue else []
        return {"claims": out}, Usage("test", 100, 50, "h", len(user), round(self.wait * 1000))


def items_for(scan, services=FOUR):
    return [it for it in prioritize(scan, load_assets("lab/assets.yaml")) if it.service in services]


def run(scan, model, services=FOUR, **kw):
    return analyse_team(scan, items_for(scan, services), lambda q: [PASSAGE], model, **kw)


def test_each_worker_sees_only_its_own_service(scan):
    model = PerService({"payments-api": [[claim("payments-api negotiated X25519.", "fact")]]})
    report = run(scan, model)
    assert sorted(model.prompts) == sorted(FOUR)
    for svc, (prompt,) in model.prompts.items():
        others = [s for s in FOUR if s != svc]
        assert f'"target": "{svc}"' in prompt and not any(
            f'"target": "{o}"' in prompt for o in others
        )
    assert report["status"] == "complete" and len(report["usage"]) == 4
    assert [c["text"] for c in report["claims"]] == ["payments-api negotiated X25519."]
    assert [s["step"] for s in report["trace"]].count("worker") == 4 and report["trace"][-1][
        "step"
    ] == "report"


def test_workers_run_in_parallel_and_latency_is_the_slowest_worker(scan):
    model = PerService(wait=0.3)
    t0 = time.monotonic()
    report = run(scan, model)
    assert model.peak > 1 and time.monotonic() - t0 < 4 * 0.3
    assert report["latency_ms"] == 300  # one call per worker, side by side: not 4 x 300


def test_a_failed_worker_leaves_the_others_and_marks_the_run_incomplete(scan):
    ok = claim("payments-api negotiated X25519.", "fact")
    report = run(scan, PerService({"payments-api": [[ok]]}, fail={"auth-service"}))
    assert report["status"] == "incomplete: auth-service: APITimeoutError: Request timed out."
    assert [c["text"] for c in report["claims"]] == [ok["text"]]
    (step,) = [s for s in report["trace"] if s.get("service") == "auth-service"]
    assert step["error"] and step["calls"] == 0


def test_the_call_budget_is_shared_and_stops_workers_past_it(scan):
    report = run(scan, PerService(), budget=Budget(max_calls=2))
    assert len(report["usage"]) == 2 and report["status"].count("call budget of 2 spent") == 2


def test_the_token_budget_stops_new_calls_once_spent(scan):
    model = PerService()
    report = run(scan, model, services=FOUR[:1], budget=Budget(max_calls=9, max_tokens=150))
    assert report["status"] == "complete"  # 150 tokens: the one call needed fits exactly
    spent = Budget(max_calls=9, max_tokens=150)
    spent.tokens = 150
    assert (
        "token budget of 150 spent" in run(scan, model, services=FOUR[:1], budget=spent)["status"]
    )


def test_a_worker_repairs_once_and_counts_it(scan):
    bad = claim("payments-api is quantum-safe.", "fact")
    good = claim("payments-api negotiated X25519.", "fact")
    model = PerService({"payments-api": [[bad], [good]]})
    report = run(scan, model)
    assert (
        len(model.prompts["payments-api"]) == 2 and "<rejected>" in model.prompts["payments-api"][1]
    )
    assert [c["text"] for c in report["claims"]] == [good["text"]] and report["repaired"] == 1
    assert report["first_pass"]["rejected"] == 1


def test_no_items_means_no_calls(scan):
    report = analyse_team(scan, [], lambda q: [PASSAGE], PerService())
    assert report["status"] == "complete" and report["claims"] == [] and report["usage"] == []
