"""Orchestration: cache, limits, retries and fallback around one LLM call.

`AnalystService.analyse(snapshot)` always returns a valid `AnalysisResponse`:
either an LLM analysis that passed every check, or the template analysis with
a `fallback_reason`. It never returns partly valid LLM output.

Thread safety: FastAPI runs the route in its thread pool, so several requests
can be here at once. One mutex guards the cache, the in-flight table and the
rate limiter; the provider call itself happens outside it.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .client import GroqClient, LLMClient, LLMError
from .context import EvidenceBundle, build_bundle
from .fallback import template_analysis
from .prompt import PROMPT_VERSION, SYSTEM, user_message
from .schema import AnalysisResponse
from .validate import Violation, fallback_reason, validate

log = logging.getLogger("vigil.analyst")

MAX_ATTEMPTS = 2
BACKOFF = 1.0  # seconds before retrying a transient error that gave no retry-after
MAX_BACKOFF = 3.0  # a longer provider-requested wait is not worth holding the request for
CACHE_SIZE = 100
MAX_CONCURRENT = 2
RATE_WINDOW = 60.0


@dataclass(frozen=True)
class Settings:
    api_key: str | None = None
    model: str | None = None
    timeout: float = 30.0
    max_per_minute: int = 10

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        key = env.get("VIGIL_LLM_API_KEY") or None
        model = env.get("VIGIL_LLM_MODEL") or None
        if key and not model:
            raise ValueError("VIGIL_LLM_API_KEY is set but VIGIL_LLM_MODEL is not; set both, or neither")
        timeout = float(env.get("VIGIL_LLM_TIMEOUT") or 30)
        per_minute = int(env.get("VIGIL_LLM_MAX_PER_MINUTE") or 10)
        if timeout <= 0 or per_minute <= 0:
            raise ValueError("VIGIL_LLM_TIMEOUT and VIGIL_LLM_MAX_PER_MINUTE must be positive")
        return cls(key, model, timeout, per_minute)

    def __repr__(self) -> str:  # never show the key
        return f"Settings(model={self.model!r}, enabled={bool(self.api_key)}, timeout={self.timeout})"


class _Limiter:
    """A sliding one-minute window on provider calls plus a cap on calls in flight. Caller holds the lock."""

    def __init__(self, per_minute: int, concurrent: int, clock: Callable[[], float]):
        self.per_minute, self.concurrent, self.clock = per_minute, concurrent, clock
        self.calls: deque[float] = deque()
        self.active = 0

    def _trim(self) -> float:
        now = self.clock()
        while self.calls and self.calls[0] <= now - RATE_WINDOW:
            self.calls.popleft()
        return now

    def try_acquire(self) -> bool:
        now = self._trim()
        if len(self.calls) >= self.per_minute or self.active >= self.concurrent:
            return False
        self.calls.append(now)
        self.active += 1
        return True

    def release(self) -> None:
        self.active -= 1

    def wait_time(self) -> float:
        """Seconds until a call would be allowed by the per-minute window (0 if now)."""
        now = self._trim()
        if len(self.calls) < self.per_minute:
            return 0.0
        return max(0.0, self.calls[0] + RATE_WINDOW - now)


class AnalystService:
    def __init__(self, client: LLMClient | None, settings: Settings | None = None, *,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 max_concurrent: int = MAX_CONCURRENT, cache_size: int = CACHE_SIZE):
        self.client = client
        self.settings = settings or Settings()
        self._sleep = sleep
        self._mu = threading.Lock()
        self._limiter = _Limiter(self.settings.max_per_minute, max_concurrent, clock)
        self._cache: OrderedDict[tuple, AnalysisResponse] = OrderedDict()
        self._cache_size = cache_size
        self._inflight: dict[tuple, Future] = {}

    @classmethod
    def from_env(cls) -> AnalystService:
        s = Settings.from_env()
        client = GroqClient(s.api_key, s.model) if s.api_key else None
        log.info("LLM analyst %s", f"enabled with model {s.model}" if client else "disabled (no VIGIL_LLM_API_KEY)")
        return cls(client, s)

    @property
    def enabled(self) -> bool:
        return self.client is not None

    @property
    def model(self) -> str | None:
        return self.client.model if self.client else None

    def wait_time(self) -> float:
        """For batch callers (the evaluation) that would rather wait than be rate-limited."""
        with self._mu:
            return self._limiter.wait_time()

    # ------------------------------------------------------------------ entry point
    def analyse(self, snapshot: dict, refresh: bool = False) -> AnalysisResponse:
        t0 = time.perf_counter()
        bundle = build_bundle(snapshot)
        if not self.enabled:
            return self._template(snapshot, bundle, "disabled", 0, t0)

        key = (bundle.snapshot_hash, self.model, PROMPT_VERSION)
        with self._mu:
            hit = None if refresh else self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
            leader = hit is None and key not in self._inflight
            if leader:
                fut: Future = Future()
                self._inflight[key] = fut
            elif hit is None:
                fut = self._inflight[key]
        if hit is not None:
            return self._served(hit, t0)
        if not leader:  # an identical request is already paying for this call: share its result
            return self._served(fut.result(), t0)

        try:
            result = self._run(snapshot, bundle, t0)
            fut.set_result(result)
            return result
        except BaseException as exc:
            fut.set_exception(exc)
            raise
        finally:
            with self._mu:
                self._inflight.pop(key, None)

    # ------------------------------------------------------------------ internals
    def _served(self, resp: AnalysisResponse, t0: float) -> AnalysisResponse:
        """A result this request did not pay for: from the cache or from an identical request in flight."""
        update = {"latency_ms": round((time.perf_counter() - t0) * 1000)}
        if resp.source == "llm":
            update["cached"] = True
        return resp.model_copy(update=update)

    def _run(self, snapshot: dict, bundle: EvidenceBundle, t0: float) -> AnalysisResponse:
        violations: list[Violation] | None = None
        attempts, tokens_in, tokens_out = 0, [], []
        reason = "provider_error"
        for attempt in range(1, MAX_ATTEMPTS + 1):
            with self._mu:
                allowed = self._limiter.try_acquire()
            if not allowed:
                reason = "rate_limited"
                break
            attempts += 1
            error: LLMError | None = None
            try:
                reply = self.client.complete(SYSTEM, user_message(bundle, violations), self.settings.timeout)
            except LLMError as exc:
                error = exc
            except Exception as exc:  # an adapter bug must not turn into a 500: fall back, don't retry
                error = LLMError("provider_error", retryable=False, detail=type(exc).__name__)
            finally:
                with self._mu:
                    self._limiter.release()  # before any backoff sleep, so a waiting retry holds no slot

            if error is not None:
                reason = error.reason
                log.warning("analyst attempt %d for %s failed: %s", attempt, bundle.incident_id, error)
                wait = BACKOFF if error.retry_after is None else error.retry_after
                if not error.retryable or attempt == MAX_ATTEMPTS or wait > MAX_BACKOFF:
                    break
                self._sleep(wait)
                continue

            tokens_in.append(reply.input_tokens)
            tokens_out.append(reply.output_tokens)
            result = validate(reply.text, bundle.allowed)
            if result.ok:
                resp = self._response(bundle, "llm", None, reply.model, attempts, tokens_in, tokens_out, t0,
                                      result.analysis)
                with self._mu:
                    self._cache[(bundle.snapshot_hash, self.model, PROMPT_VERSION)] = resp
                    while len(self._cache) > self._cache_size:
                        self._cache.popitem(last=False)
                self._log(resp, [])
                return resp
            violations = result.violations
            reason = fallback_reason(violations)
            log.warning("analyst attempt %d for %s rejected: %s", attempt, bundle.incident_id,
                        _count_kinds(violations))
        return self._template(snapshot, bundle, reason, attempts, t0, tokens_in, tokens_out, violations or [])

    def _template(self, snapshot, bundle, reason, attempts, t0, tokens_in=(), tokens_out=(), violations=()):
        resp = self._response(bundle, "template", reason, None, attempts, tokens_in, tokens_out, t0,
                              template_analysis(snapshot, bundle))
        self._log(resp, violations)
        return resp

    @staticmethod
    def _response(bundle, source, reason, model, attempts, tokens_in, tokens_out, t0, analysis) -> AnalysisResponse:
        return AnalysisResponse(
            incident_id=bundle.incident_id,
            source=source,
            fallback_reason=reason,
            model=model,
            prompt_version=PROMPT_VERSION,
            snapshot_hash=bundle.snapshot_hash,
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            latency_ms=round((time.perf_counter() - t0) * 1000),
            attempts=attempts,
            input_tokens=_total(tokens_in),
            output_tokens=_total(tokens_out),
            omitted_alerts=bundle.omitted_alerts,
            analysis=analysis,
        )

    @staticmethod
    def _log(resp: AnalysisResponse, violations) -> None:
        # Metadata only: never the key, the prompt or the evidence.
        log.info("analysis %s source=%s reason=%s model=%s attempts=%d latency_ms=%d tokens=%s/%s violations=%s",
                 resp.incident_id, resp.source, resp.fallback_reason, resp.model, resp.attempts, resp.latency_ms,
                 resp.input_tokens, resp.output_tokens, _count_kinds(violations))


def _total(values) -> int | None:
    known = [v for v in values if v is not None]
    return sum(known) if known else None


def _count_kinds(violations) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in violations:
        out[v.kind] = out.get(v.kind, 0) + 1
    return out
