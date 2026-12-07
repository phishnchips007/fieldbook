"""The one door to a language model (SPEC §8, D11, D13).

A Reasoner takes a system prompt, a user message and a JSON schema, and returns JSON that matches
the schema plus what the call cost. Nothing else in Fieldbook talks to a model, so swapping
providers, or replaying recorded answers, means swapping this object.

- Claude: a real, paid call with the user's own key (ANTHROPIC_API_KEY or an `ant auth login`
  profile). Model and effort come from config, never from code.
- Recorded: answers saved from earlier real calls, keyed by a hash of the prompt. Tests and the
  public replay use it, so they cost nothing and never touch the network.
"""

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

import anthropic

MODEL = os.environ.get("FIELDBOOK_MODEL", "claude-opus-5-5")
EFFORT = os.environ.get("FIELDBOOK_EFFORT", "medium")
NO_KEY = "no model key: set ANTHROPIC_API_KEY (or run `ant auth login`)"


class ReasonerError(RuntimeError):
    """The model could not give a usable answer (refusal, cut off, no recording)."""


@dataclass
class Usage:
    model: str
    input_tokens: int
    output_tokens: int
    prompt_sha256: str  # the event log keeps the hash and size of prompts, never the text
    prompt_chars: int
    duration_ms: int = 0  # wall time of the call (recordings made before this field read as 0)


# List price in dollars per million tokens (input, output). A model missing here reports no cost.
PRICES = {"claude-opus-5-5": (4, 20)}


def cost(usage: list[dict]) -> float | None:
    """Dollars at list price for these calls; None if any model's price is unknown."""
    if any(u["model"] not in PRICES for u in usage):
        return None
    return round(sum(u["input_tokens"] * PRICES[u["model"]][0]
                     + u["output_tokens"] * PRICES[u["model"]][1] for u in usage) / 1e6, 4)  # fmt: skip


class Reasoner(Protocol):
    def structured(self, system: str, user: str, schema: dict) -> tuple[dict, Usage]: ...


def prompt_hash(system: str, user: str, schema: dict) -> str:
    body = json.dumps([system, user, schema], sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


class Claude:
    def __init__(
        self, model: str = MODEL, effort: str = EFFORT, timeout: float | None = None
    ) -> None:
        """`timeout` (seconds) bounds each call; a call that runs over raises ReasonerError."""
        try:
            self.client = anthropic.Anthropic(**({"timeout": timeout} if timeout else {}))
        except anthropic.AnthropicError as e:  # e.g. a named profile that does not exist
            raise ReasonerError(f"{NO_KEY} ({e})") from e
        self.model, self.effort = model, effort

    def structured(self, system: str, user: str, schema: dict) -> tuple[dict, Usage]:
        # Structured outputs guarantee the reply is JSON matching the schema. Server-side
        # fallbacks retry on another model if this one declines for a safety reason.
        t0 = time.monotonic()
        try:
            r = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.AnthropicError as e:
            raise ReasonerError(f"{type(e).__name__}: {e}") from e
        except TypeError as e:  # the SDK's way of saying no credentials were found
            if "authentication" not in str(e):
                raise
            raise ReasonerError(NO_KEY) from e
        if r.stop_reason in ("refusal", "max_tokens"):
            raise ReasonerError(f"model stopped early: {r.stop_reason}")
        text = next(b.text for b in r.content if b.type == "text")
        usage = Usage(r.model, r.usage.input_tokens, r.usage.output_tokens,
                      prompt_hash(system, user, schema), len(system) + len(user),
                      round((time.monotonic() - t0) * 1000))  # fmt: skip
        return json.loads(text), usage


class Recorded:
    """Replays answers from a JSON file. With `live`, calls it and saves what it returns."""

    def __init__(self, path: str | Path, live: Reasoner | None = None) -> None:
        self.path, self.live = Path(path), live
        self.answers = json.loads(self.path.read_text()) if self.path.exists() else {}
        self._lock = threading.Lock()  # parallel workers record into the same file

    def structured(self, system: str, user: str, schema: dict) -> tuple[dict, Usage]:
        key = prompt_hash(system, user, schema)
        if key not in self.answers:
            if not self.live:
                raise ReasonerError(f"no recorded answer for prompt {key[:12]}")
            out, usage = self.live.structured(
                system, user, schema
            )  # outside the lock: calls overlap
            with self._lock:
                self.answers[key] = {"output": out, "usage": asdict(usage)}
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(self.answers, indent=1, sort_keys=True))
        a = self.answers[key]
        return a["output"], Usage(**a["usage"])
