import logging
import threading
import time

import pytest
from analyst_fakes import FakeClient, invented_ip_reply, valid_reply, variant

from vigil.analyst import service as service_mod
from vigil.analyst.client import GroqClient, LLMError
from vigil.analyst.context import build_bundle
from vigil.analyst.prompt import PROMPT_VERSION, SYSTEM
from vigil.analyst.schema import AnalysisResponse
from vigil.analyst.service import BACKOFF, AnalystService, Settings


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture()
def snap(analyst_runtime, chain_incident_id):
    return analyst_runtime.analysis_snapshot(chain_incident_id)


def make(client, per_minute=10, **kw):
    sleeps = []
    clock = Clock()
    svc = AnalystService(client, Settings("test-key", client.model if client else None, 30.0, per_minute),
                         clock=clock, sleep=sleeps.append, **kw)
    svc.sleeps, svc.clock = sleeps, clock
    return svc


def test_disabled_returns_labelled_template(snap):
    r = AnalystService(None).analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts, r.model, r.cached) == ("template", "disabled", 0, None, False)
    assert r.snapshot_hash == build_bundle(snap).snapshot_hash
    assert r.prompt_version == PROMPT_VERSION
    AnalysisResponse.model_validate(r.model_dump())


def test_success(snap):
    client = FakeClient(valid_reply(snap))
    r = make(client).analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts, r.model) == ("llm", None, 1, "fake-model")
    assert (r.input_tokens, r.output_tokens, r.cached) == (100, 50, False)
    assert r.incident_id == snap["incident"]["id"]
    system, user, timeout = client.calls[0]
    assert system == SYSTEM and timeout == 30.0 and "<evidence>" in user and "rejected" not in user


def test_retry_after_invalid_output_quotes_violations_not_the_output(snap):
    client = FakeClient("MARKER-PROSE {not json", valid_reply(snap))
    svc = make(client)
    r = svc.analyse(snap)
    assert (r.source, r.attempts, r.input_tokens, r.output_tokens) == ("llm", 2, 200, 100)
    retry_msg = client.calls[1][1]
    assert "rejected" in retry_msg and "invalid_json" in retry_msg
    assert "MARKER-PROSE" not in retry_msg
    assert svc.sleeps == []  # invalid output is retried at once


def test_two_failures_fall_back_and_never_return_partial_output(snap):
    client = FakeClient("not json", invented_ip_reply(snap))
    r = make(client).analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts, r.model) == ("template", "grounding_error", 2, None)
    assert "198.51.100.77" not in r.model_dump_json()
    assert "unknown_ip" in client.calls[1][1] or "invalid_json" in client.calls[1][1]


def test_timeout_is_retried_once(snap):
    svc = make(FakeClient(LLMError("timeout", retryable=True), valid_reply(snap)))
    r = svc.analyse(snap)
    assert (r.source, r.attempts) == ("llm", 2)
    assert svc.sleeps == [BACKOFF]

    svc = make(FakeClient(LLMError("timeout", retryable=True)))
    r = svc.analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts) == ("template", "timeout", 2)


def test_permanent_error_is_not_retried(snap):
    client = FakeClient(LLMError("provider_error", retryable=False, status=401))
    svc = make(client)
    r = svc.analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts) == ("template", "provider_error", 1)
    assert len(client.calls) == 1 and svc.sleeps == []


def test_provider_429_honours_short_retry_after_and_gives_up_on_long(snap):
    svc = make(FakeClient(LLMError("rate_limited", True, 429, retry_after=0.5), valid_reply(snap)))
    assert svc.analyse(snap).source == "llm" and svc.sleeps == [0.5]

    client = FakeClient(LLMError("rate_limited", True, 429, retry_after=30))
    svc = make(client)
    r = svc.analyse(snap)
    assert (r.fallback_reason, r.attempts, len(client.calls), svc.sleeps) == ("rate_limited", 1, 1, [])


def test_adapter_crash_falls_back_without_retry(snap):
    client = FakeClient(RuntimeError("boom"))
    r = make(client).analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts, len(client.calls)) == ("template", "provider_error", 1, 1)


def test_cache_hit_makes_no_call(snap):
    client = FakeClient(valid_reply(snap))
    svc = make(client)
    first, second = svc.analyse(snap), svc.analyse(snap)
    assert len(client.calls) == 1
    assert (first.cached, second.cached) == (False, True)
    assert first.analysis == second.analysis and first.generated_at == second.generated_at
    # Another incident ID is another key, even with the same content.
    svc.analyse(variant(snap, 1))
    assert len(client.calls) == 2


def test_failures_are_not_cached(snap):
    client = FakeClient("not json")
    svc = make(client)
    svc.analyse(snap)
    svc.analyse(snap)
    assert len(client.calls) == 4


def test_cache_is_bounded_lru(snap):
    snaps = {s["incident"]["id"]: s for s in (variant(snap, i) for i in range(3))}
    client = FakeClient(lambda user: _reply_for(user, snaps))
    svc = make(client, per_minute=100, cache_size=2)
    a, b, c = snaps.values()
    svc.analyse(a)
    svc.analyse(b)
    svc.analyse(a)  # a is now most recent
    svc.analyse(c)  # evicts b
    assert len(client.calls) == 3
    assert svc.analyse(a).cached is True
    assert svc.analyse(b).cached is False
    assert len(client.calls) == 4


def _reply_for(user, snaps):
    incident_id = user.split("Analyse incident ", 1)[1].split(".", 1)[0]
    return valid_reply(snaps[incident_id])


def test_refresh_skips_cache_but_counts_toward_rate_limit(snap):
    client = FakeClient(valid_reply(snap))
    svc = make(client, per_minute=2)
    svc.analyse(snap)
    r = svc.analyse(snap, refresh=True)
    assert (r.source, r.cached, len(client.calls)) == ("llm", False, 2)
    r = svc.analyse(snap, refresh=True)
    assert (r.source, r.fallback_reason, r.attempts, len(client.calls)) == ("template", "rate_limited", 0, 2)
    assert svc.analyse(snap).cached is True  # the cache still serves without a call


def test_rate_limit_window_counts_retries_and_slides(snap):
    client = FakeClient(lambda user: valid_reply(snap) if "IN-9" not in user else valid_reply(variant(snap, 1)))
    svc = make(client, per_minute=1)
    assert svc.analyse(snap).source == "llm"
    r = svc.analyse(variant(snap, 1))
    assert (r.fallback_reason, r.attempts, len(client.calls)) == ("rate_limited", 0, 1)
    assert svc.wait_time() == pytest.approx(60.0)
    svc.clock.t += 61
    assert svc.wait_time() == 0.0
    assert svc.analyse(variant(snap, 1)).source == "llm"

    # The retry of a bad answer needs a slot too.
    client = FakeClient("not json", valid_reply(snap))
    r = make(client, per_minute=1).analyse(snap)
    assert (r.fallback_reason, r.attempts, len(client.calls)) == ("rate_limited", 1, 1)


def test_wait_time_for_several_slots(snap):
    client = FakeClient(lambda user: valid_reply(snap) if "IN-9" not in user else valid_reply(variant(snap, 1)))
    svc = make(client, per_minute=3)
    svc.analyse(snap)  # one call at t=1000
    svc.clock.t += 10
    svc.analyse(variant(snap, 1))  # one call at t=1010
    svc.clock.t += 10  # t=1020: one slot free now, two once the call at 1000 expires
    assert svc.wait_time() == 0.0
    assert svc.wait_time(2) == pytest.approx(40.0)
    assert svc.wait_time(3) == pytest.approx(50.0)
    assert svc.wait_time(5) == pytest.approx(50.0)  # never more than the whole window can hold


def test_concurrency_cap(snap):
    gate = threading.Event()
    client = FakeClient(lambda user: valid_reply(snap) if "IN-9" not in user else valid_reply(variant(snap, 1)),
                        gate=gate)
    svc = make(client, max_concurrent=1)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("a", svc.analyse(snap)))
    t.start()
    assert client.entered.wait(10)
    r = svc.analyse(variant(snap, 1))  # a different incident, while the only slot is busy
    assert (r.fallback_reason, r.attempts) == ("rate_limited", 0)
    gate.set()
    t.join(10)
    assert out["a"].source == "llm"


def test_concurrent_identical_requests_make_one_call(snap):
    gate = threading.Event()
    client = FakeClient(valid_reply(snap), gate=gate)
    svc = make(client)
    results = []
    threads = [threading.Thread(target=lambda: results.append(svc.analyse(snap))) for _ in range(3)]
    threads[0].start()
    assert client.entered.wait(10)
    for t in threads[1:]:
        t.start()
    time.sleep(0.2)  # let the followers reach the in-flight table
    gate.set()
    for t in threads:
        t.join(10)
    assert len(client.calls) == 1
    assert [r.source for r in results] == ["llm"] * 3
    assert sorted(r.cached for r in results) == [False, True, True]


def test_logs_carry_metadata_only(snap, caplog):
    caplog.set_level(logging.INFO, logger="vigil.analyst")
    secret = "gsk_SECRET_test_key_123"
    client = FakeClient("not json", valid_reply(snap))
    svc = AnalystService(client, Settings(secret, "fake-model"), sleep=lambda s: None)
    svc.analyse(snap)
    text = caplog.text
    assert "source=llm" in text and "attempts=2" in text
    bundle = build_bundle(snap)
    for forbidden in (secret, bundle.text[:200], SYSTEM[:80], *bundle.allowed.accounts):
        assert forbidden not in text
    assert secret not in repr(svc.settings) and secret not in repr(GroqClient(secret, "m"))


def test_settings_from_env():
    assert Settings.from_env({}).api_key is None
    s = Settings.from_env({"VIGIL_LLM_API_KEY": "k", "VIGIL_LLM_MODEL": "m", "VIGIL_LLM_TIMEOUT": "12",
                           "VIGIL_LLM_MAX_PER_MINUTE": "3"})
    assert (s.model, s.timeout, s.max_per_minute) == ("m", 12.0, 3)
    with pytest.raises(ValueError, match="VIGIL_LLM_MODEL"):
        Settings.from_env({"VIGIL_LLM_API_KEY": "k"})
    with pytest.raises(ValueError):
        Settings.from_env({"VIGIL_LLM_API_KEY": "k", "VIGIL_LLM_MODEL": "m", "VIGIL_LLM_TIMEOUT": "0"})
    assert service_mod.AnalystService.from_env().enabled is False  # conftest clears the real env


@pytest.mark.parametrize("name", ["VIGIL_LLM_TIMEOUT", "VIGIL_LLM_MAX_PER_MINUTE"])
def test_a_bad_setting_is_named_but_its_value_is_never_shown(name):
    # A key pasted on the wrong line of .env must not end up in a traceback.
    secret = "gsk_not_a_real_key_0123456789"
    with pytest.raises(ValueError) as info:
        Settings.from_env({"VIGIL_LLM_API_KEY": "k", "VIGIL_LLM_MODEL": "m", name: secret})
    assert name in str(info.value)
    assert secret not in str(info.value) and info.value.__cause__ is None and info.value.__suppress_context__


def test_bundle_budget_setting():
    assert Settings.from_env({}).max_bundle_chars == service_mod.MAX_BUNDLE_CHARS
    assert Settings.from_env({"VIGIL_LLM_MAX_BUNDLE_CHARS": "0"}).max_bundle_chars is None
    assert Settings.from_env({"VIGIL_LLM_MAX_BUNDLE_CHARS": "50000"}).max_bundle_chars == 50000
    assert Settings().max_bundle_chars is None  # constructed directly: no budget unless asked for
    with pytest.raises(ValueError):
        Settings.from_env({"VIGIL_LLM_MAX_BUNDLE_CHARS": "-1"})


def test_the_service_sends_the_budgeted_bundle(snap):
    budgeted = build_bundle(snap, 12_000)
    client = FakeClient(template_reply_for(snap, budgeted))
    svc = AnalystService(client, Settings("k", client.model, 30.0, 10, 12_000))
    r = svc.analyse(snap)
    assert (r.source, r.trimmed_for_size, r.snapshot_hash) == ("llm", True, budgeted.snapshot_hash)
    assert r.omitted_alerts == budgeted.omitted_alerts
    assert budgeted.text in client.calls[0][1].replace("\u003c", "<").replace("\u003e", ">")


def test_a_longer_backoff_waits_out_a_provider_rate_limit(snap):
    client = FakeClient(LLMError("rate_limited", retryable=True, status=429, retry_after=30.0), valid_reply(snap))
    svc = make(client, max_backoff=60.0)
    r = svc.analyse(snap)
    assert (r.source, r.attempts, svc.sleeps) == ("llm", 2, [30.0])
    r = make(FakeClient(LLMError("rate_limited", retryable=True, status=429, retry_after=30.0))).analyse(snap)
    assert (r.source, r.fallback_reason, r.attempts) == ("template", "rate_limited", 1)  # the dashboard default


def template_reply_for(snap, bundle):
    from vigil.analyst.fallback import template_analysis
    return template_analysis(snap, bundle).model_dump_json()
