"""Grounding checks for an analysis against the evidence bundle it was built from.

What these checks do: catch identifiers the evidence does not contain (alert
IDs, tactics, ATT&CK IDs, IPs, hostnames, accounts), missing citations,
schema breaks and over-long fields.

What they do not do: prove a claim is true. A real IP can still be described
wrongly, and a hostname or account invented inside free text is not detected
(only IPv4 addresses, alert IDs and ATT&CK IDs are scanned for in prose).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from .context import Allowed
from .schema import Analysis

ViolationKind = Literal[
    "invalid_json", "schema", "unknown_alert_id", "unknown_tactic", "unknown_mitre",
    "unknown_ip", "unknown_hostname", "unknown_account",
]

# Deliberately loose patterns, so near-misses are captured and then fail the exact comparison:
# "10.0.0.1234" is captured whole (and rejected), not shortened to a valid-looking "10.0.0.123".
IPV4_RE = re.compile(r"(?<![\d.])\d+(?:\.\d+){3}(?!\d|\.\d)")
ALERT_RE = re.compile(r"(?<![A-Za-z0-9])AL-\d+(?!\d)")
MITRE_RE = re.compile(r"(?<![A-Za-z0-9])T\d{4,}(?:\.\d+)?(?!\d)")
_FENCE_RE = re.compile(r"\A```[A-Za-z]*[ \t]*\n(.*)\n```\Z", re.DOTALL)
_PUNCT = " \t\r\n.,;:!?()[]{}<>\"'`"


@dataclass(frozen=True)
class Violation:
    kind: ViolationKind
    where: str  # e.g. "findings[2].claim"
    detail: str  # short, never a large chunk of model output

    def __str__(self) -> str:
        return f"{self.kind} at {self.where}: {self.detail}"


@dataclass(frozen=True)
class Result:
    analysis: Analysis | None  # set only when there are no violations
    violations: list[Violation]

    @property
    def ok(self) -> bool:
        return not self.violations


def _short(s: str, n: int = 80) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def strip_fence(text: str) -> str:
    """Remove one surrounding Markdown code fence, if there is one. No other repair."""
    t = text.strip()
    m = _FENCE_RE.match(t)
    return m.group(1).strip() if m else t


def _loc(parts) -> str:
    out = ""
    for p in parts:
        out += f"[{p}]" if isinstance(p, int) else (f".{p}" if out else str(p))
    return out or "(root)"


def parse(text: str) -> tuple[Analysis | None, list[Violation]]:
    """Steps 1 and 2: JSON, then the schema."""
    try:
        obj = json.loads(strip_fence(text))
    except (json.JSONDecodeError, RecursionError) as exc:
        return None, [Violation("invalid_json", "(root)", _short(str(exc)))]
    try:
        return Analysis.model_validate(obj), []
    except ValidationError as exc:
        return None, [Violation("schema", _loc(e["loc"]), _short(e["msg"])) for e in exc.errors(include_input=False)]


def norm(s: str) -> str:
    """Strip surrounding whitespace and punctuation: the only difference forgiven everywhere."""
    return s.strip(_PUNCT)


def _free_text(a: Analysis) -> list[tuple[str, str]]:
    fields = [("summary", a.summary)]
    for i, s in enumerate(a.attack_path):
        fields += [(f"attack_path[{i}].description", s.description), (f"attack_path[{i}].tactic", s.tactic)]
    fields += [(f"findings[{i}].claim", f.claim) for i, f in enumerate(a.findings)]
    fields += [(f"next_steps[{i}].action", s.action) for i, s in enumerate(a.next_steps)]
    fields += [(f"uncertainties[{i}]", u) for i, u in enumerate(a.uncertainties)]
    return fields


def ground(a: Analysis, allowed: Allowed) -> list[Violation]:
    """Steps 3 to 6: every identifier must come from the bundle."""
    out: list[Violation] = []
    tactics = {t.casefold() for t in allowed.tactics}

    def cite(where: str, ids: list[str]) -> None:
        for j, aid in enumerate(ids):
            if aid not in allowed.alert_ids:
                out.append(Violation("unknown_alert_id", f"{where}.alert_ids[{j}]", _short(aid)))

    for i, s in enumerate(a.attack_path):
        cite(f"attack_path[{i}]", s.alert_ids)
        if norm(s.tactic).casefold() not in tactics:
            out.append(Violation("unknown_tactic", f"attack_path[{i}].tactic", _short(s.tactic)))
    for i, f in enumerate(a.findings):
        cite(f"findings[{i}]", f.alert_ids)
    for i, s in enumerate(a.next_steps):
        cite(f"next_steps[{i}]", s.alert_ids)

    ref = a.referenced
    for j, ip in enumerate(ref.ips):
        if norm(ip) not in allowed.ips:
            out.append(Violation("unknown_ip", f"referenced.ips[{j}]", _short(ip)))
    for j, h in enumerate(ref.hostnames):
        if norm(h).lower() not in allowed.hostnames:
            out.append(Violation("unknown_hostname", f"referenced.hostnames[{j}]", _short(h)))
    for j, acc in enumerate(ref.accounts):
        if acc.strip() not in allowed.accounts:
            out.append(Violation("unknown_account", f"referenced.accounts[{j}]", _short(acc)))
    for j, m in enumerate(ref.mitre_ids):
        if norm(m) not in allowed.mitre_ids:  # exact: a sub-technique is not allowed via its parent
            out.append(Violation("unknown_mitre", f"referenced.mitre_ids[{j}]", _short(m)))

    for where, text in _free_text(a):
        for ip in IPV4_RE.findall(text):
            if ip not in allowed.ips:
                out.append(Violation("unknown_ip", where, ip))
        for aid in ALERT_RE.findall(text):
            if aid not in allowed.alert_ids:
                out.append(Violation("unknown_alert_id", where, aid))
        for m in MITRE_RE.findall(text):
            if m not in allowed.mitre_ids:
                out.append(Violation("unknown_mitre", where, m))
    return out


def validate(text: str, allowed: Allowed) -> Result:
    analysis, violations = parse(text)
    if analysis is None:
        return Result(None, violations)
    violations = ground(analysis, allowed)
    return Result(None if violations else analysis, violations)


def fallback_reason(violations: list[Violation]) -> str:
    """Map violations to the API's fallback_reason vocabulary."""
    kinds = {v.kind for v in violations}
    if "invalid_json" in kinds:
        return "invalid_json"
    if "schema" in kinds:
        return "schema_error"
    return "grounding_error"
