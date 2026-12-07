"""The multi-agent variant of the analyst (SPEC D4, the M4 experiment).

Same job and same report as `analyst.analyse`, split differently: a supervisor hands each
service to its own worker, and the workers run in parallel. Each worker looks up the standards
for its service, then makes one model call that sees only that service's data, then repairs
once if the validator rejected anything. A join step merges what the workers wrote.

What it adds, and what the experiment measures, is the cost of that: more calls, more tokens
(the instructions are sent once per worker), and a run that can finish partly. A shared budget
caps the calls and tokens, each call has a timeout, and a worker that fails leaves the others'
claims in place with the run marked "incomplete" and the reason.
"""

import operator
import threading
import time
from dataclasses import asdict
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from fieldbook.agents.analyst import (
    SYSTEM,
    Emit,
    Retriever,
    _cite,
    _claims,
    _ordered,
    _rejected,
    _step,
    prompt_for,
    queries,
    repair_prompt,
    schema,
)
from fieldbook.agents.claims import review
from fieldbook.agents.reasoner import Reasoner, ReasonerError, Usage, cost
from fieldbook.prioritize import Item, unobserved


class Budget:
    """Calls and tokens the whole team may spend, shared by workers running at the same time."""

    def __init__(self, max_calls: int, max_tokens: int | None = None) -> None:
        self.max_calls, self.max_tokens = max_calls, max_tokens
        self.calls = self.tokens = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        """Reserve one call, or raise ReasonerError if the budget is spent."""
        with self._lock:
            if self.calls >= self.max_calls:
                raise ReasonerError(f"call budget of {self.max_calls} spent")
            if self.max_tokens is not None and self.tokens >= self.max_tokens:
                raise ReasonerError(f"token budget of {self.max_tokens:,} spent")
            self.calls += 1

    def spend(self, usage: Usage) -> None:
        with self._lock:
            self.tokens += usage.input_tokens + usage.output_tokens


class Work(TypedDict):
    """What the supervisor sends one worker."""

    scan: dict
    items: list[Item]


class State(TypedDict, total=False):
    scan: dict
    items: list[Item]
    results: Annotated[list[dict], operator.add]  # one per worker
    usage: Annotated[list[dict], operator.add]
    trace: Annotated[list[dict], operator.add]
    claims: list[dict]
    passages: dict[str, dict]
    first_pass: dict
    repaired: int
    status: str
    latency_ms: int


def team_graph(retrieve: Retriever, reasoner: Reasoner, budget: Budget, emit: Emit | None = None):
    """supervisor -> one worker per service, in parallel -> report"""

    def send(step: dict) -> dict:
        if emit:
            emit(step)
        return step

    def supervise(st: State) -> list[Send] | list[str]:
        by: dict[str, list[Item]] = {}
        for it in st["items"]:
            by.setdefault(it.service, []).append(it)
        return [Send("worker", {"scan": st["scan"], "items": i}) for i in by.values()] or ["report"]

    def worker(w: Work) -> State:
        t0, scan, items = time.monotonic(), w["scan"], w["items"]
        service = items[0].service
        found = {q: retrieve(q) for q in queries(scan, items)}
        passages = {p["id"]: p for hits in found.values() for p in hits}
        obs, unseen, shape = {o["id"]: o for o in scan["observations"]}, unobserved(items), schema([service])  # fmt: skip
        usage, claims, first, repaired, error = [], [], None, 0, None

        def ask(user: str) -> dict:
            budget.take()
            out, u = reasoner.structured(SYSTEM, user, shape)
            budget.spend(u)
            usage.append(asdict(u))
            return out

        try:
            prompt = prompt_for(scan, items, passages)
            claims = review(_claims(ask(prompt)), obs, passages, unseen)
            bad = [c for c in claims if c["status"] == "rejected"]
            first = {"claims": len(claims), "rejected": len(bad), "unobserved_recommendations":
                     sum(c["kind"] == "recommendation" and (c["lane"], c["service"]) in unseen for c in claims)}  # fmt: skip
            if bad:
                fixed = review(_claims(ask(repair_prompt(prompt, bad)), start=len(claims)), obs, passages, unseen)  # fmt: skip
                claims = [c for c in claims if c["status"] == "accepted"] + fixed
                repaired = sum(c["status"] == "accepted" for c in fixed)
        except ReasonerError as e:  # timeout, refusal, budget: keep what this worker already has
            error = str(e)
        ok = sum(c["status"] == "accepted" for c in claims)
        step = send(_step("worker", t0, service=service, searches=[{"query": q, "passages": [_cite(p) for p in h]} for q, h in found.items()],
                          calls=len(usage), cost_usd=cost(usage), input_tokens=sum(u["input_tokens"] for u in usage),
                          output_tokens=sum(u["output_tokens"] for u in usage), claims=len(claims), accepted=ok, repaired=repaired,
                          rejected=[_rejected(c) for c in claims if c["status"] == "rejected"], error=error))  # fmt: skip
        result = {"service": service, "claims": claims, "passages": passages, "usage": usage,
                  "first_pass": first, "repaired": repaired, "error": error}  # fmt: skip
        return {"results": [result], "usage": usage, "trace": [step]}

    def report(st: State) -> State:
        t0, results = time.monotonic(), st.get("results", [])
        claims = [c for r in results for c in r["claims"]]
        everything = {k: p for r in results for k, p in r["passages"].items()}
        cited = sorted({i for c in claims for i in c["citation_ids"] if i in everything})
        failed = [
            f"{r['service']}: {r['error']}"
            for r in sorted(results, key=lambda r: r["service"])
            if r["error"]
        ]
        drafts = [r["first_pass"] for r in results if r["first_pass"]]
        ok = sum(c["status"] == "accepted" for c in claims)
        step = send(_step("report", t0, claims=len(claims), accepted=ok, rejected=len(claims) - ok,
                          passages_cited=len(cited), incomplete=failed))  # fmt: skip
        return {
            "claims": _ordered(claims, st["items"]),
            "passages": {i: everything[i] for i in cited},
            "first_pass": {k: sum(d[k] for d in drafts) for k in ("claims", "rejected", "unobserved_recommendations")},
            "repaired": sum(r["repaired"] for r in results),
            "status": "complete" if not failed else "incomplete: " + "; ".join(failed),
            # Workers run side by side, so the wait is the slowest worker's calls, not the sum.
            "latency_ms": max((sum(u["duration_ms"] for u in r["usage"]) for r in results), default=0),
            "trace": [step],
        }  # fmt: skip

    g = StateGraph(State)
    g.add_node("worker", worker)
    g.add_node("report", report)
    g.add_conditional_edges(START, supervise, ["worker", "report"])
    g.add_edge("worker", "report")
    g.add_edge("report", END)
    return g.compile()


def analyse_team(scan: dict, items: list[Item], retrieve: Retriever, reasoner: Reasoner,
                 emit: Emit | None = None, budget: Budget | None = None) -> dict:  # fmt: skip
    """Same inputs and report shape as `analyse`. The default budget is a write and a repair per
    service, which is the most the design ever needs."""
    budget = budget or Budget(max_calls=2 * len({it.service for it in items}))
    st = team_graph(retrieve, reasoner, budget, emit).invoke({"scan": scan, "items": items})
    keys = (
        "claims",
        "passages",
        "usage",
        "first_pass",
        "repaired",
        "trace",
        "status",
        "latency_ms",
    )
    return {k: st.get(k, []) for k in keys}
