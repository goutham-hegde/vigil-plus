"""The shape of an incident analysis, and of the API response that carries it.

The same `Analysis` model validates LLM output and the template fallback, so
both obey the same limits. `strict=True` stops Pydantic from coercing types
("1" is not an int here), and `extra="forbid"` rejects unknown keys.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

SUMMARY_MAX = 600
TEXT_MAX = 400
ACTION_MAX = 300
UNCERTAINTY_MAX = 300
TACTIC_MAX = 60
REF_ITEM_MAX = 200
REF_LIST_MAX = 30
CITATIONS_MAX = 15


def _text(max_length: int):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=max_length)]


AlertId = _text(32)
Citations = Annotated[list[AlertId], Field(min_length=1, max_length=CITATIONS_MAX)]
RefList = Annotated[list[_text(REF_ITEM_MAX)], Field(max_length=REF_LIST_MAX)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AttackStep(_Strict):
    order: int = Field(ge=1, le=8)
    tactic: _text(TACTIC_MAX)
    description: _text(TEXT_MAX)
    alert_ids: Citations


class Finding(_Strict):
    claim: _text(TEXT_MAX)
    basis: Literal["observed", "inferred"]
    alert_ids: Citations


class NextStep(_Strict):
    phase: Literal["contain", "investigate", "remediate"]
    priority: int = Field(ge=1, le=10)
    action: _text(ACTION_MAX)
    alert_ids: Citations


class Referenced(_Strict):
    ips: RefList
    hostnames: RefList
    accounts: RefList
    mitre_ids: RefList


class Analysis(_Strict):
    summary: _text(SUMMARY_MAX)
    attack_path: Annotated[list[AttackStep], Field(min_length=1, max_length=8)]
    findings: Annotated[list[Finding], Field(min_length=1, max_length=8)]
    next_steps: Annotated[list[NextStep], Field(min_length=1, max_length=10)]
    referenced: Referenced
    uncertainties: Annotated[list[_text(UNCERTAINTY_MAX)], Field(max_length=5)]


FallbackReason = Literal[
    "disabled", "timeout", "provider_error", "rate_limited", "invalid_json", "schema_error", "grounding_error",
]


class AnalysisResponse(BaseModel):
    """What `POST /api/incidents/{id}/analysis` returns."""

    incident_id: str
    source: Literal["llm", "template"]
    fallback_reason: FallbackReason | None = None
    model: str | None = None
    prompt_version: str
    snapshot_hash: str
    generated_at: str
    latency_ms: int
    attempts: int
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached: bool = False
    omitted_alerts: int = 0
    trimmed_for_size: bool = False  # evidence was cut to fit the size budget (see coverage in the bundle)
    analysis: Analysis
