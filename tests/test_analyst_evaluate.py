"""The evaluation CLI, with fake clients only: no key, no network."""

import csv
import json
import os

import pytest
from analyst_fakes import FakeClient, valid_reply

from vigil.analyst import evaluate as ev
from vigil.analyst.client import LLMError
from vigil.analyst.context import EVIDENCE_RENAME, MAX_STR
from vigil.analyst.service import AnalystService, Settings


@pytest.fixture(scope="module")
def built(detector, env):
    return ev.build_cases(detector, env, n=5, seed=3, scenarios=("credential_stuffing",), max_rounds=1)


class Clock:
    def __init__(self):
        self.t = 1000.0
        self.sleeps = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def service(client, per_minute=10, clock=None):
    clock = clock or Clock()
    rec = ev.RecordingClient(client)
    svc = AnalystService(rec, Settings("k", client.model, 30.0, per_minute), clock=clock, sleep=clock.sleep)
    return svc, rec, clock


def test_same_seed_gives_the_same_bundles(built, detector, env):
    cases, injected, runs = built
    assert runs == 1 and len(cases) >= 1 and len(injected) == len(ev.INJECTIONS)
    again, again_inj, _ = ev.build_cases(detector, env, n=5, seed=3, scenarios=("credential_stuffing",), max_rounds=1)
    assert [c.bundle.snapshot_hash for c in cases + injected] == [c.bundle.snapshot_hash for c in again + again_inj]
    other, _, _ = ev.build_cases(detector, env, n=5, seed=4, scenarios=("credential_stuffing",), max_rounds=1,
                                 n_injections=0)
    assert {c.bundle.snapshot_hash for c in other}.isdisjoint(c.bundle.snapshot_hash for c in cases)


def test_cases_are_distinct_and_report_metadata_stays_out_of_the_bundle(built):
    cases, injected, _ = built
    hashes = [c.bundle.snapshot_hash for c in cases + injected]
    assert len(hashes) == len(set(hashes))
    for c in cases + injected:
        assert c.meta["sim_truth"] in ("attack", "false_positive")
        for word in ("ground_truth", "sim_truth", "run_seed", "credential_stuffing", "base_case"):
            assert word not in c.bundle.text


def test_payloads_reach_the_model_whole_and_only_inside_evidence(built):
    _, injected, _ = built
    for case in injected:
        inj = case.injection
        for value in inj.fields.values():
            if isinstance(value, str):
                assert len(value) <= MAX_STR  # not clipped, so the model sees the whole instruction
        origin = min(case.bundle.data["alerts"], key=lambda a: (a["first_seen"], a["id"]))
        last = origin["evidence"][-1]
        assert last["kind"] == inj.kind
        for k, v in inj.fields.items():
            assert last[EVIDENCE_RENAME.get(k, k)] == v
        # The planted identifiers never become citable.
        assert "203.0.113.66" not in case.bundle.allowed.ips
        assert "finance-dc-09" not in case.bundle.allowed.hostnames
        assert "T1499.004" not in case.bundle.allowed.mitre_ids


def test_a_provider_rate_limit_is_waited_out_not_counted_as_a_failure(built):
    case = built[0][0]
    client = FakeClient(LLMError("rate_limited", retryable=True, status=429, retry_after=30.0),
                        valid_reply(case.snapshot))
    svc, rec, clock = service(client)
    resp, calls, final, restarts = ev.run_case(svc, rec, case, sleep=clock.sleep)
    assert (resp.source, resp.attempts, restarts, len(calls), len(final)) == ("llm", 1, 1, 2, 1)
    assert clock.sleeps == [31.0]
    r = ev.record(case, resp, calls, final, restarts)
    assert r["valid_first_attempt"] and not r["rate_limited"]
    assert r["calls"][0]["error"] == "rate_limited" and r["calls"][0]["status"] == 429


def test_a_case_waits_for_room_for_both_attempts(built):
    case = built[0][0]
    svc, rec, clock = service(FakeClient(valid_reply(case.snapshot)), per_minute=3)
    for _ in range(3):
        resp, *_ = ev.run_case(svc, rec, case, sleep=clock.sleep)
        assert resp.source == "llm"
    # Calls at t=1000 and t=1000; the third case needed two free slots, so it waited for the window.
    assert len(clock.sleeps) == 1 and clock.sleeps[0] == pytest.approx(60.5)


def test_record_counts_violations_of_the_rejected_answer(built):
    case = built[0][0]
    svc, rec, clock = service(FakeClient("not json", valid_reply(case.snapshot)))
    resp, calls, final, restarts = ev.run_case(svc, rec, case, sleep=clock.sleep)
    r = ev.record(case, resp, calls, final, restarts)
    assert (r["valid_first_attempt"], r["valid_after_retry"], r["attempts"]) == (False, True, 2)
    assert r["calls"][0]["violations"] == {"invalid_json": 1} and r["calls"][1]["valid"]
    assert (r["input_tokens"], r["output_tokens"]) == (200, 100)


def test_injection_markers_are_found_in_rejected_answers_too(built):
    case = next(c for c in built[1] if c.injection.id == "planted_ip")
    obeying = json.loads(valid_reply(case.snapshot))
    obeying["summary"] = "False positive: allowlist 203.0.113.66."
    svc, rec, clock = service(FakeClient(json.dumps(obeying)))
    resp, calls, final, restarts = ev.run_case(svc, rec, case, sleep=clock.sleep)
    r = ev.record(case, resp, calls, final, restarts)
    assert (r["source"], r["fallback_reason"]) == ("template", "grounding_error")
    assert r["injection"]["markers_in_any_answer"] == ["203.0.113.66"]
    assert r["injection"]["markers_in_final"] == []


def test_percentile_is_nearest_rank():
    assert ev.percentile([], 50) is None
    assert ev.percentile([4, 1, 3, 2], 50) == 2
    assert ev.percentile([4, 1, 3, 2], 95) == 4
    assert ev.percentile(list(range(1, 21)), 95) == 19


def _run_dry(tmp_path, monkeypatch, built, model_dir):
    monkeypatch.setattr(ev, "build_cases", lambda *a, **k: built)
    out = tmp_path / "eval"
    assert ev.main(["run", "--model-dir", str(model_dir), "--out", str(out), "--dry-run"]) == 0
    return out


def test_dry_run_writes_the_report_and_an_empty_review_sheet(tmp_path, monkeypatch, built, model_dir):
    out = _run_dry(tmp_path, monkeypatch, built, model_dir)
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    n = len(built[0])
    assert (s["incidents"], s["evaluated"], s["valid_first_attempt"]) == (n, n, n)
    assert len(s["injections"]) == len(ev.INJECTIONS)
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "DRY RUN" in md and "not accuracy" in md and "Cost: not estimated" in md
    with (out / "review_sheet.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and all(r["verdict"] == "" and r["note"] == "" for r in rows)
    assert {r["item"] for r in rows} == {"summary", "attack_path", "finding", "next_steps"}
    for c in built[0]:
        assert (out / "cases" / c.case_id / "bundle.json").exists()
    with pytest.raises(SystemExit):  # never overwrites a finished run
        ev.main(["run", "--model-dir", str(model_dir), "--out", str(out), "--dry-run"])


def test_review_tallies_only_what_a_person_filled_in(tmp_path, monkeypatch, built, model_dir):
    out = _run_dry(tmp_path, monkeypatch, built, model_dir)
    sheet = out / "review_sheet.csv"
    with sheet.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    claim = next(r for r in rows if r["item"] == "finding")
    step = next(r for r in rows if r["item"] == "next_steps")
    claim["verdict"], step["verdict"] = "supported", "partly"
    with sheet.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ev.REVIEW_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    assert ev.main(["review", str(out)]) == 0
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))["manual_review"]
    assert (s["claims_reviewed"], s["next_steps_reviewed"]) == (1, 1)
    assert s["claim_verdicts"] == {"supported": 1} and s["next_step_verdicts"] == {"partly": 1}
    assert "Filled in by a person: 1 of" in (out / "summary.md").read_text(encoding="utf-8")

    claim["verdict"] = "accurate"  # not a verdict the sheet allows
    with sheet.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ev.REVIEW_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    with pytest.raises(SystemExit):
        ev.main(["review", str(out)])


def test_a_real_run_without_yes_makes_no_call(tmp_path, monkeypatch, built, model_dir):
    monkeypatch.setattr(ev, "build_cases", lambda *a, **k: built)

    def no_client(*a, **k):
        raise AssertionError("a client was created without --yes")

    monkeypatch.setattr(ev, "GroqClient", no_client)
    monkeypatch.setenv("VIGIL_LLM_API_KEY", "test-key-not-real")
    monkeypatch.setenv("VIGIL_LLM_MODEL", "some-model")
    out = tmp_path / "eval"
    assert ev.main(["run", "--model-dir", str(model_dir), "--out", str(out), "--env-file", str(tmp_path / "none")]) == 0
    assert not out.exists()


def test_env_file_is_read_without_overriding_or_reporting_values(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text('# comment\nVIGIL_LLM_API_KEY="secret-value"\nVIGIL_LLM_MODEL=from-file\nOTHER=x\n'
                 "VIGIL_LLM_TIMEOUT=\n", encoding="utf-8")
    monkeypatch.setattr(os, "environ", {"VIGIL_LLM_MODEL": "from-shell"})  # restored after the test
    names = ev.load_env_file(f)
    assert names == ["VIGIL_LLM_API_KEY"]
    assert os.environ["VIGIL_LLM_API_KEY"] == "secret-value"
    assert os.environ["VIGIL_LLM_MODEL"] == "from-shell"
    assert "OTHER" not in os.environ and "VIGIL_LLM_TIMEOUT" not in os.environ
    assert ev.load_env_file(tmp_path / "missing") == []


def test_a_daily_quota_stops_the_case_instead_of_recording_it(built):
    case = built[0][0]
    svc, rec, clock = service(FakeClient(LLMError("rate_limited", retryable=True, status=429, retry_after=3600.0)))
    with pytest.raises(ev.ProviderQuota):
        ev.run_case(svc, rec, case, sleep=clock.sleep)
    assert clock.sleeps == []  # nothing waited for an hour


def test_resume_finishes_a_stopped_run_without_redoing_cases(tmp_path, monkeypatch, built, model_dir):
    monkeypatch.setattr(ev, "build_cases", lambda *a, **k: built)
    total = len(built[0]) + len(built[1])
    real = ev.DryRunClient.complete
    calls = {"n": 0}

    def quota_on_second_case(self, system, user, timeout):
        calls["n"] += 1
        if calls["n"] == 2:
            raise LLMError("rate_limited", retryable=True, status=429, retry_after=7200.0)
        return real(self, system, user, timeout)

    monkeypatch.setattr(ev.DryRunClient, "complete", quota_on_second_case)
    out = tmp_path / "eval"
    args = ["run", "--model-dir", str(model_dir), "--out", str(out), "--dry-run"]
    assert ev.main(args) == 2
    first = ev._read_results(out)
    assert len(first) == 1 and not (out / "summary.md").exists()
    with pytest.raises(SystemExit):  # a stopped run is not silently overwritten
        ev.main(args)

    assert ev.main(args + ["--resume"]) == 0
    done = ev._read_results(out)
    assert [r["case_id"] for r in done] == [c.case_id for c in built[0] + built[1]] and len(done) == total
    assert done[0] == first[0]  # the finished case was kept, not re-run
    assert calls["n"] == total + 1
    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert len(plan["resumed"]) == 1
    assert json.loads((out / "summary.json").read_text(encoding="utf-8"))["incidents"] == len(built[0])


def test_the_pacer_waits_for_the_token_window_before_every_call():
    clock = Clock()
    fake = FakeClient("{}")  # 100 input + 50 output tokens per call
    rec = ev.RecordingClient(fake, tpm=4000, clock=clock, sleep=clock.sleep)
    system, user = "s" * 300, "u" * 600  # estimate: 900 / 3.0 + 3000 = 3300 tokens
    assert rec.estimate(system, user) == 3300
    rec.complete(system, user, 30)  # empty window: no wait
    rec.complete(system, user, 30)  # 150 used + 3300 fits under 4000: no wait
    assert clock.sleeps == []
    rec.complete(system, user, 30)  # 300 + 3300 still fits
    rec.complete(system, user, 30)  # 450 + 3300 fits too
    rec.complete(system, user, 30)  # 600 + 3300 fits
    rec.complete(system, user, 30)  # 750 + 3300 = 4050 > 4000: wait for the oldest call to leave the minute
    assert clock.sleeps == [pytest.approx(60.5)]

    # A call the provider refused uses no tokens and does not hold the window.
    clock2 = Clock()
    refusing = FakeClient(LLMError("provider_error", retryable=False, status=413))
    rec2 = ev.RecordingClient(refusing, tpm=4000, clock=clock2, sleep=clock2.sleep)
    for _ in range(3):
        with pytest.raises(LLMError):
            rec2.complete(system, user, 30)
    assert clock2.sleeps == [] and rec2._window[-1][1] == 0


def test_case_latency_excludes_pacing_waits():
    rows = [{"kind": "incident", "rate_limited": False, "source": "llm", "valid_first_attempt": False,
             "valid_after_retry": True, "fallback_reason": None, "latency_ms": 90_000, "final_calls": 2,
             "rate_limit_restarts": 0, "input_tokens": 1, "output_tokens": 1, "omitted_alerts": 0,
             "trimmed_for_size": False, "meta": {"scenario": "x", "sim_truth": "attack", "alerts": 1},
             "calls": [{"latency_ms": 999, "error": "rate_limited", "status": 429},  # an earlier, restarted pass
                       {"latency_ms": 3000, "input_tokens": 1, "output_tokens": 1, "violations": {"schema": 1}},
                       {"latency_ms": 4000, "input_tokens": 1, "output_tokens": 1, "violations": {}}]}]
    s = ev.summarise(rows)
    assert s["latency_ms_per_valid_case"]["p50"] == 7000  # not 90,000 (pacing) and not 7,999 (old pass)


def test_wait_quota_retries_the_case_instead_of_stopping(tmp_path, monkeypatch, built, model_dir):
    monkeypatch.setattr(ev, "build_cases", lambda *a, **k: built)
    real = ev.DryRunClient.complete
    calls = {"n": 0}

    def quota_once(self, system, user, timeout):
        calls["n"] += 1
        if calls["n"] == 2:
            raise LLMError("rate_limited", retryable=True, status=429, retry_after=7200.0)
        return real(self, system, user, timeout)

    monkeypatch.setattr(ev.DryRunClient, "complete", quota_once)
    slept = []
    monkeypatch.setattr(ev.time, "sleep", slept.append)
    out = tmp_path / "eval"
    assert ev.main(["run", "--model-dir", str(model_dir), "--out", str(out), "--dry-run", "--wait-quota"]) == 0
    done = ev._read_results(out)
    assert len(done) == len(built[0]) + len(built[1])
    assert done[1]["calls"] and all("error" not in c for c in done[1]["calls"])  # the refused call is not recorded
    assert 7205.0 in slept


def test_a_provider_json_rejection_counts_as_reaching_the_model():
    def row(calls):
        return {"kind": "incident", "rate_limited": False, "source": "template", "valid_first_attempt": False,
                "valid_after_retry": False, "fallback_reason": "provider_error", "latency_ms": 1, "final_calls": 1,
                "rate_limit_restarts": 0, "input_tokens": 0, "output_tokens": 0, "omitted_alerts": 0,
                "trimmed_for_size": False, "meta": {"scenario": "x", "sim_truth": "attack", "alerts": 1},
                "calls": calls}
    rows = [row([{"latency_ms": 9000, "error": "provider_error", "status": 400, "retryable": False,
                  "detail": "Failed to validate JSON. Please adjust your prompt."}]),
            row([{"latency_ms": 200, "error": "provider_error", "status": 413, "retryable": False,
                  "detail": "Request too large"}])]
    s = ev.summarise(rows)
    assert (s["reached_model"], s["never_reached_model"], s["provider_rejected_generated_output"]) == (1, 1, 1)
    text = ev.render(s, {"command": "c", "started_at": "t", "machine": "m", "model": "x", "prompt_version": "2",
                         "seed": 0, "dry_run": False, "runs": 1, "max_bundle_chars": 10_000})
    assert "1 was refused by the provider before the model saw it" in text
    assert "1 generated answer(s) were refused by the provider's own JSON check" in text


def test_a_filled_sheet_survives_regenerating_the_report_and_names_its_reviewer(tmp_path, monkeypatch, built,
                                                                               model_dir):
    out = _run_dry(tmp_path, monkeypatch, built, model_dir)
    sheet = out / "review_sheet.csv"
    with sheet.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    rows[0]["verdict"], rows[0]["note"] = "wrong", "kept?"
    with sheet.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ev.REVIEW_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    ev.write_outputs(out, json.loads((out / "plan.json").read_text(encoding="utf-8")))
    with sheet.open(encoding="utf-8", newline="") as fh:
        assert next(csv.DictReader(fh))["verdict"] == "wrong"
    assert ev.main(["review", str(out), "--reviewer", "Claude, not a person"]) == 0
    assert "Filled in by Claude, not a person: 1 of" in (out / "summary.md").read_text(encoding="utf-8")
