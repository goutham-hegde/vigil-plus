"""LLM provider access behind one small protocol, plus the Groq adapter.

The rest of the analyst only knows `LLMClient.complete()`, `LLMReply` and
`LLMError`, so a different provider is one new class here.

The Groq adapter calls Groq's OpenAI-compatible Chat Completions endpoint
with plain httpx, which never retries on its own: the service's two-attempt
cap is the only retry logic. It uses JSON object mode
(`response_format={"type": "json_object"}`), which Groq documents for all
chat models; whether the JSON matches our schema is checked by `validate.py`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

import httpx

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
MAX_COMPLETION_TOKENS = 4096  # room for reasoning models' hidden reasoning plus a ~1.5k-token answer
TRANSIENT_STATUS = frozenset({422, 429, 498, 500, 502, 503, 504})

ErrorReason = Literal["timeout", "provider_error", "rate_limited"]


@dataclass(frozen=True)
class LLMReply:
    text: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None


@dataclass(eq=False)  # eq=False keeps the exception hashable, as exceptions should be
class LLMError(Exception):
    """A failed provider call. `retryable` is False for auth and other permanent 4xx errors."""

    reason: ErrorReason
    retryable: bool
    status: int | None = None
    retry_after: float | None = None
    detail: str = field(default="")

    def __str__(self) -> str:
        return f"{self.reason} (status={self.status}, retryable={self.retryable}): {self.detail}"


class LLMClient(Protocol):
    model: str

    def complete(self, system: str, user: str, timeout: float) -> LLMReply: ...


def _retry_after(headers: httpx.Headers) -> float | None:
    try:
        value = float(headers.get("retry-after", ""))
    except ValueError:
        return None
    return value if value >= 0 else None


def _error_detail(resp: httpx.Response) -> str:
    """The provider's error message, cut short. Never includes request content or the key."""
    try:
        msg = resp.json()["error"]["message"]
    except Exception:
        msg = resp.reason_phrase
    return str(msg)[:200]


class GroqClient:
    def __init__(self, api_key: str, model: str, http: httpx.Client | None = None):
        if not api_key or not model:
            raise ValueError("GroqClient needs an API key and a model name")
        self._key = api_key
        self.model = model
        self._http = http or httpx.Client()

    def __repr__(self) -> str:  # never show the key
        return f"GroqClient(model={self.model!r})"

    def complete(self, system: str, user: str, timeout: float) -> LLMReply:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "max_completion_tokens": MAX_COMPLETION_TOKENS,
            "response_format": {"type": "json_object"},
        }
        try:
            resp = self._http.post(GROQ_URL, json=payload, timeout=timeout,
                                   headers={"Authorization": f"Bearer {self._key}"})
        except httpx.TimeoutException as exc:
            raise LLMError("timeout", retryable=True, detail=type(exc).__name__) from None
        except httpx.HTTPError as exc:
            raise LLMError("provider_error", retryable=True, detail=type(exc).__name__) from None

        if resp.status_code != 200:
            status = resp.status_code
            raise LLMError(
                "rate_limited" if status == 429 else "provider_error",
                retryable=status in TRANSIENT_STATUS,
                status=status,
                retry_after=_retry_after(resp.headers),
                detail=_error_detail(resp),
            )
        try:
            body = resp.json()
            text = body["choices"][0]["message"].get("content") or ""
            usage = body.get("usage") or {}
            return LLMReply(text=text, model=body.get("model") or self.model,
                            input_tokens=usage.get("prompt_tokens"), output_tokens=usage.get("completion_tokens"))
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise LLMError("provider_error", retryable=True, status=200, detail="unexpected response shape") from None
