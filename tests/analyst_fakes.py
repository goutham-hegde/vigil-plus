"""Test doubles for the LLM analyst. Nothing here touches the network."""

from __future__ import annotations

import copy
import json
import threading

from vigil.analyst.client import LLMReply
from vigil.analyst.context import build_bundle
from vigil.analyst.fallback import template_analysis


class FakeClient:
    """Plays a script of replies: strings are returned as model text, exceptions are raised,
    callables get the user message and return text. The last item repeats once the script runs out."""

    def __init__(self, *script, model="fake-model", on_call=None, gate: threading.Event | None = None):
        self.script = list(script)
        self.model = model
        self.on_call = on_call
        self.gate = gate
        self.entered = threading.Event()
        self.calls: list[tuple[str, str, float]] = []
        self._mu = threading.Lock()

    def complete(self, system: str, user: str, timeout: float) -> LLMReply:
        with self._mu:
            self.calls.append((system, user, timeout))
            item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        self.entered.set()
        if self.on_call:
            self.on_call()
        if self.gate is not None:
            assert self.gate.wait(10), "test gate never opened"
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            item = item(user)
        return LLMReply(text=item, model=self.model, input_tokens=100, output_tokens=50)


def valid_reply(snapshot: dict) -> str:
    """A grounded answer for this snapshot (the template analysis, posing as model output)."""
    return template_analysis(snapshot, build_bundle(snapshot)).model_dump_json()


def variant(snapshot: dict, n: int) -> dict:
    """The same incident under another ID: a different bundle, hash and cache key."""
    snap = copy.deepcopy(snapshot)
    snap["incident"]["id"] = f"IN-9{n:03d}"
    return snap


def invented_ip_reply(snapshot: dict) -> str:
    """Grounded except for one IP that is not in the evidence."""
    a = template_analysis(snapshot, build_bundle(snapshot)).model_dump()
    a["summary"] = "Traffic was also sent to 198.51.100.77."
    return json.dumps(a)
