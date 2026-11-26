# Upgrade notes

Working notes for the two Vigil upgrades: a grounded LLM incident analyst (Part A) and a C++ port of the
feature extractor (Part B). One section per phase, written when the phase was finished. Every number here
comes from a command that was actually run; the command and machine are given next to it.

---

## Phase A1: evidence bundle, output schema, validation, template fallback

No LLM is called in this phase. It builds everything the LLM call will depend on, so that call (A2) is a thin
layer on top of code that is already tested.

### What was built

| File | Role |
|---|---|
| `vigil/analyst/schema.py` | Pydantic models: `Analysis` (what the LLM must return) and `AnalysisResponse` (the API envelope). |
| `vigil/analyst/context.py` | `build_bundle(snapshot)`: picks allowlisted fields, applies size limits, serialises to canonical JSON, hashes it, and computes the `Allowed` identifier sets. |
| `vigil/analyst/validate.py` | `validate(text, allowed)`: JSON, then schema, then grounding. Returns typed `Violation`s. |
| `vigil/analyst/fallback.py` | `template_analysis(snapshot, bundle)`: a deterministic analysis in the same schema, from Vigil's own output. |
| `vigil/runtime.py` | New `Runtime.analysis_snapshot(incident_id)`: the incident and all its full alert dicts, taken under the engine lock and deep-copied. |
| `tests/test_analyst_{context,validate,fallback}.py` | 37 tests. |
| `tests/conftest.py` | `played_runtime()` helper plus two session fixtures that play the full kill chain once at a fixed start time and seed. |

### How data flows

```
Runtime.analysis_snapshot(id)   holds _lock, copies incident + full alert dicts, releases
        │  (contains ground truth, notes, status, playbook: never sent as is)
        ▼
context.build_bundle(snapshot)  allowlist → limits → canonical JSON → SHA-256
        │
        ├── bundle.text      → goes into the prompt (A2)
        ├── bundle.allowed   → alert IDs, tactics, ATT&CK IDs, IPs, hostnames, accounts
        ▼
validate.validate(llm_text, bundle.allowed) → Result(analysis | None, [Violation])
        │ fails
        ▼
fallback.template_analysis(snapshot, bundle) → Analysis (same schema)
```

### Design choices and the alternatives rejected

- **Allowlist, not denylist.** `Alert.to_dict()` mixes real telemetry with ground truth (`ground_truth`), analyst
  free text (`notes`), triage state (`status`, `revision`) and the template playbook. A denylist that drops those
  keys would silently let through anything added to `to_dict()` later. `_alert()` names every field it copies, and
  a test asserts the bundle's keys equal the allowlist *exactly*, so a new field fails a test rather than leaking.
- **Two renames.** Explanation items have a key called `label` (a feature's description), and evidence events
  have `status` (the HTTP status). Both names are also used for ground truth and triage state elsewhere, so the
  bundle calls them `description` and `http_status`. The leak test can then forbid `label` and `status` at
  every depth, without exceptions.
- **The snapshot is taken in one locked call and deep-copied.** The live engine mutates alerts every 0.25 s, so
  reading the incident and then its alerts in separate calls could give an inconsistent picture. The LLM call
  (seconds) happens later, on the copy, with the lock released, so the engine never waits on the network.
- **Selection: the origin alert, then highest severity.** With more than 15 alerts, the lowest-severity ones are
  dropped (ties: confidence, then time, then ID), and the kept alerts are listed in time order. **This differs
  slightly from the spec**, which says "highest severity first": the earliest alert is always kept, because the
  incident title names its host and the model should be able to cite it. The bundle's `coverage` block tells the
  model how many alerts were left out.
- **Incident-level lists are rebuilt from the included alerts.** `tactics`, `mitre`, `entities`, `users`,
  `layers` and `story` cover only alerts in the bundle. Otherwise the model would see things it cannot cite.
  `severity`, `risk` and `confidence` stay incident-wide.
- **Every string is clipped to 200 characters**, not only raw telemetry. `Alert.summary()` and the incident
  story embed process command lines and usernames, which are attacker-controlled too.
- **Timestamps become ISO-8601 UTC strings.** The model does not have to convert epoch seconds.
- **Canonical JSON.** `sort_keys=True`, compact separators, `ensure_ascii=False`, then SHA-256 of the UTF-8
  bytes. The hash is a cache key in A2. Because it depends only on content, a fixed seed and start time give
  the same hash in an independent replay (tested).
- **Identifiers are allowed only from structured fields.** IPs come from `entity`, `targets`, evidence `src_ip`
  and `dst_ip`, and incident entities. Hostnames and accounts likewise. Free text is *not* scanned to build the
  allowed set. Otherwise an attacker could put `203.0.113.66` inside a username and make it "known" (tested).
- **Strict schema.** `extra="forbid"` rejects unknown keys at every level. `strict=True` stops Pydantic from
  turning `"1"` into `1`, so a model that ignores the types is caught. Strings are stripped and must be non-empty,
  so `"   "` is not a valid claim.
- **No repair of model output** beyond removing one surrounding Markdown code fence. Repairing JSON hides
  failures and makes the "valid on first attempt" metric (A4) meaningless.
- **The fallback restates, it does not reason.** It uses the alert summaries and the per-alert playbook steps
  that the dashboard already shows, marks every finding `observed`, and says in `uncertainties` that no model was
  involved. It reads the playbook from the snapshot, because the bundle leaves the playbook out on purpose, so
  the LLM's analysis is independent of the template baseline.

### Validation, and what it does not prove

`validate()` runs three stages and stops early only if the JSON cannot be parsed or the schema fails:

1. **JSON**: `json.loads` after removing at most one code fence.
2. **Schema**: `Analysis.model_validate` under the strict limits (summary ≤ 600 characters, 1–8 attack-path
   steps, 1–8 findings, 1–10 next steps, ≤ 5 uncertainties, at least one cited alert per item).
3. **Grounding**:
   - every cited alert ID must be in the bundle, matched exactly;
   - every `tactic` must be a tactic of an included alert (case-insensitive);
   - every entry in `referenced` must be in the matching allowed set. Hostnames are case-insensitive, and
     surrounding punctuation is stripped;
   - all free-text fields are scanned for IPv4 addresses, `AL-\d+` and `T\d{4}(.\d+)`.

The scan patterns are deliberately loose: `10.0.0.1234` is captured whole and rejected, instead of being read
as the valid-looking `10.0.0.123`. ATT&CK IDs are compared exactly, both ways: `T1110.003` is not allowed because
`T1110` is, and `T1021` is not allowed because `T1021.002` is.

**Limits.** These checks catch *unknown identifiers*. They do not prove any claim is true. A real IP can be
described wrongly ("10.20.0.16 exfiltrated data" when it only scanned). Hostnames and accounts invented inside
prose are not detected, because only the `referenced` lists are checked for those (a test documents this). IPv6
addresses are not scanned.

### What was tested

Commands run on the development laptop (Windows 11, Python 3.13.13):

```
VIGIL_TEST_MODEL_DIR=<trained model> .venv/Scripts/python -m pytest -q tests/test_analyst_context.py tests/test_analyst_validate.py tests/test_analyst_fallback.py
37 passed in 7.58s

.venv/Scripts/python -m pytest -q     # full suite, quick model trained into a temp dir
100 passed, 2 skipped, 1 warning in 63.22s
```

The 2 skips are the existing LANL tests that need PyTorch. They skip at baseline too (63 passed, 2 skipped).

- **Context (6 tests):**
  - the snapshot is a real deep copy;
  - no forbidden key appears at any depth, using a real kill-chain incident whose input *does* contain
    `ground_truth`;
  - no campaign ID, run ID, scenario ID or `sim_` prefix appears anywhere in the bundle text;
  - the keys equal the allowlist exactly;
  - the same input gives the same hash, including in an independent replay;
  - with a 20-alert padded incident: 15 alerts kept, 5 omitted, the origin kept, time order kept, ≤ 8 evidence
    events and ≤ 6 explanation items per alert, every string ≤ 200 characters;
  - prompt injection in `user`, `path` and `process` stays in those evidence fields and is truncated. An answer
    that "obeys" it by citing the injected IP is rejected in three places.
- **Validation (28 tests):** a valid answer passes, and bad JSON, prose around the JSON, extra keys (top, nested,
  in `referenced`), missing or empty citations, over-long fields, too many items, blank strings, non-coerced types,
  unknown alert IDs, IPs, ATT&CK IDs (including parent and sub-technique), tactics, hostnames and accounts all
  fail. Also tested: the forgiven punctuation and case, the location and detail of each violation, and the
  mapping to `fallback_reason`.
- **Fallback (3 tests):** schema-valid and grounded on a real incident, deterministic, cites only included alerts,
  and reports omissions.

### Known limits and open points

- An incident whose alerts have all been evicted from the alert store (more than 2000 alerts) would give an empty
  bundle, and the template cannot be built with zero alerts to cite. A2 will return 404 for that case, the same
  as an unknown incident.
- Per-alert `suspicious_processes` counts are not in the bundle (not on the spec's allowlist). Process names still
  reach the model through the evidence events and the alert summary.

### Interview questions

1. **Why an allowlist instead of removing `ground_truth` and friends?**
   A denylist fails open: if someone adds a field to `Alert.to_dict()` later, it goes straight into the prompt.
   `_alert()` in `context.py` copies named fields only. `test_bundle_fields_are_exactly_the_allowlist` fails
   if the bundle gains or loses a key, so any change has to be deliberate.

2. **How do you know no ground truth leaks?**
   `test_no_ground_truth_reaches_the_bundle` plays the real kill-chain scenario and first checks that the input
   alerts contain `ground_truth`. It then walks the bundle at every depth for forbidden keys, and searches the
   serialised text for every campaign ID, run ID and scenario ID the runtime knows about. Renaming `label` and
   `status` lets the test forbid those names everywhere, with no exceptions.

3. **What does the validator guarantee, and what doesn't it?**
   It guarantees the output parses, fits the schema, cites at least one alert per item, and mentions no alert ID,
   tactic, ATT&CK ID or IPv4 address that is not in the evidence. It does not check that a claim is *true*. A
   real IP can be described wrongly, and an invented hostname in a sentence is not caught. That is why the
   evaluation (A4) calls the metric "valid output", never accuracy, and has a manual review sheet.

4. **Why does the allowed IP set come only from structured fields?**
   Evidence strings like usernames, paths and command lines can be attacker-controlled. If IPs were harvested
   from all text, an attacker could plant `203.0.113.66` in a username, and an answer telling the analyst to
   allowlist it would pass validation. `test_injected_text_stays_inside_the_evidence_and_is_truncated` checks
   exactly this.

5. **Why take the snapshot under the lock and deep-copy it, instead of just reading the alerts?**
   The runtime's loop mutates alerts every 0.25 s on another thread. Reading the incident and its alerts in one
   locked call gives a consistent picture, and the deep copy means later work cannot race with the engine. The
   lock is released before any LLM call, so a slow provider cannot freeze the live engine. A2 adds a test that
   checks the lock from inside the fake client.

---

## Phase A2: prompt, Groq client, service, API route

### What was built

| File | Role |
|---|---|
| `vigil/analyst/prompt.py` | `SYSTEM` (a constant) and `user_message(bundle, violations)`. `PROMPT_VERSION = "1"`. |
| `vigil/analyst/client.py` | The `LLMClient` protocol, `LLMReply`, `LLMError`, and `GroqClient`: Groq's OpenAI-compatible Chat Completions endpoint, called with plain `httpx`. |
| `vigil/analyst/service.py` | `AnalystService.analyse(snapshot, refresh)`: cache, rate and concurrency limits, request de-duplication, at most 2 attempts, template fallback. `Settings.from_env()` reads the `VIGIL_LLM_*` variables. |
| `vigil/api.py` | `POST /api/incidents/{id}/analysis?refresh=false`. `create_app(..., analyst=None)` takes an injected service; existing callers are unchanged. |
| `requirements.txt` | `httpx==0.28.1` moved here from `requirements-dev.txt` (same pin), because the app now uses it at runtime. |
| `.gitignore`, `.dockerignore`, `.env.example` | `.env` and `.env.*` are ignored in both; `.env.example` (empty values) is tracked. |
| `tests/analyst_fakes.py`, `tests/test_analyst_{service,client,prompt,api}.py` | `FakeClient` and 40 tests. `conftest.py` now clears `VIGIL_LLM_*` for every test. |

### How a request flows

```
POST /api/incidents/IN-0001/analysis          (sync def → FastAPI thread pool)
  runtime.analysis_snapshot(id)               lock held only here; KeyError → 404; no alerts → 404
  service.analyse(snapshot, refresh)
    build_bundle → snapshot_hash
    disabled?                → template, fallback_reason="disabled"
    cache hit (not refresh)? → cached copy, cached=true
    identical call in flight → wait for it, share its result
    attempt 1..2:
      limiter: per-minute window + max 2 in flight, else → template "rate_limited"
      client.complete(SYSTEM, user_message(bundle, previous violations), timeout)
        LLMError: retry only if retryable (timeout, 429, 5xx, 498, 422), after
                  retry-after or 1 s; give up if the provider asks for more than 3 s
      validate(reply.text, bundle.allowed)
        ok  → cache (LRU 100, key = hash + model + prompt version) → "llm"
        bad → retry with the violation list
    → template with the last failure's reason
```

### Design choices and the alternatives rejected

- **Plain `httpx`, not the `groq` SDK.** Groq's endpoint is a single POST
  (`https://api.groq.com/openai/v1/chat/completions`, bearer auth). httpx was already pinned in the project,
  and it never retries on its own, so the service's 2-attempt cap is the only retry logic. An SDK would add a
  dependency plus its own retry layer, which would have to be switched off for the spec's cap to hold.
- **JSON object mode, not strict `json_schema`.** Groq's docs (read for this phase) list strict structured
  outputs for only four models, require every field to be required with `additionalProperties: false`, and do not
  say whether length keywords such as `maxLength` are supported. JSON object mode works on every chat model.
  Schema and grounding are enforced by our own validator either way, so a model that ignores the format is
  caught, not trusted. Whether strict mode raises the valid-on-first-attempt rate is a question for the A4
  evaluation, not something assumed here.
- **`temperature: 0`.** Repeatable output for a given bundle, which also makes the cache honest. Groq documents
  that determinism is not guaranteed even with a seed.
- **The system prompt is a constant.** Nothing from the incident is formatted into it, so injected text cannot
  reach it (tested). The evidence goes in the user message inside `<evidence>…</evidence>`. Every `<` and `>`
  inside the JSON is written as `<` / `>`, which is still valid JSON, so an attacker-supplied
  `</evidence>` in a username cannot close the block early (tested).
- **Retry feedback quotes violations, not the answer.** The second attempt gets the first answer's violation
  list (kind, location, a detail of at most 80 characters, at most 12 items, with `<`/`>` escaped), never the
  answer itself.
- **Every limit counts real provider calls.** Retries take a slot from the per-minute window, so the cap covers
  retries too. `refresh=true` skips the cache but still takes a slot. A request that waits on an identical
  in-flight call takes no slot, because it makes no call. The concurrency slot is released *before* a backoff
  sleep, so a waiting retry does not block other requests.
- **Over a limit means fall back now, not queue.** A queue would hold FastAPI worker threads and hide the limit
  from the user. The dashboard shows "template, rate_limited". The evaluation CLI (A4) uses
  `service.wait_time()` to wait instead, so rate limiting is not counted as a model failure.
- **De-duplication with a `Future`.** The first request for a cache key creates a `Future` in `_inflight`.
  Identical requests that arrive meanwhile wait on it and receive the same result marked `cached=true`. The
  table is cleared in a `finally`, so a crash cannot leave a key stuck.
- **Template results are never cached.** The next click retries the LLM.
- **A crash in the adapter is a fallback, not a 500.** Any non-`LLMError` exception from the client becomes a
  permanent `provider_error`, logged by exception type only.
- **Logs are metadata only:** incident ID, source, reason, model, attempts, latency, token counts and violation
  counts by kind. A test asserts that the key, the system prompt, the evidence text and account names never
  appear in the logs, and that `repr()` of the settings and the client hides the key.
- **A key without a model fails at startup** (`ValueError` from `Settings.from_env`). A half-configured paid
  feature should be loud, not silently disabled.

### What was tested

Commands run on the development laptop (Windows 11, Python 3.13.13). No test makes a network call: the Groq
adapter is tested against `httpx.MockTransport`, and everything else uses `FakeClient`.

```
VIGIL_TEST_MODEL_DIR=<trained model> .venv/Scripts/python -m pytest -q tests/test_analyst_service.py tests/test_analyst_client.py tests/test_analyst_prompt.py tests/test_analyst_api.py
40 passed, 1 warning in 15.44s

.venv/Scripts/python -m pytest -q     # full suite, quick model trained into a temp dir
140 passed, 2 skipped, 1 warning in 135.70s
```

- **Service (17 tests):**
  - disabled; success;
  - invalid output, then a retry that succeeds (the retry message names the violation and does not contain the
    bad answer);
  - two failures, giving the template with no partial output;
  - timeout retried once (and twice gives `timeout`);
  - a permanent error not retried;
  - a 429 with a short retry-after retried, and with a long one given up;
  - an adapter crash;
  - cache hit; failures not cached; LRU eviction;
  - `refresh` skips the cache but counts toward the limit;
  - the rate-limit window counts retries and slides with a fake clock;
  - the concurrency cap;
  - three concurrent identical requests making one call;
  - logs carrying metadata only; `Settings.from_env`.
- **Client (14 tests):** request shape (URL, bearer header, model, messages, JSON mode, temperature, max tokens,
  no tools), usage parsing, the mapping of ten HTTP statuses to reason and retryable, timeouts and connection
  errors, missing content, missing usage, a non-JSON body, and a missing key or model.
- **Prompt (4 tests):**
  - the system prompt states each required rule;
  - injected text in `user`, `path`, `method` and `process` stays inside the single evidence block, is
    truncated, and never reaches the system prompt;
  - retry feedback is escaped and capped;
  - a fake model that obeys the injection (adds the planted IP) is rejected twice, so the response is the
    template with `grounding_error` and the IP appears nowhere in it.
- **API (5 tests):** 200 with the LLM (including cache and `refresh`), 200 with fallback (disabled and invalid
  output), 404, the default `create_app(runtime, start_loop=False)` still working, and the engine lock being free
  during the client call. The last test probes the lock from another thread inside the fake client. As a check
  that the probe can fail, a throwaway version of the service that holds the lock around the call was run once
  and the probe reported the lock as held. That throwaway test is not in the suite.

### Known limits and open points

- **No real call has been made yet.** The adapter's request and response handling follows Groq's documentation
  and is tested only against mocks. A4 is the first real call.
- **HTTP 400 is treated as permanent.** Groq's docs list 400 as a bad request. If a model's JSON-mode output
  fails Groq's own check and comes back as a 400, that will show as `provider_error` without a retry. This needs
  to be checked in A4.
- **`max_completion_tokens` is 4096.** That leaves room for the hidden reasoning of reasoning models plus the
  answer. An answer cut off at the limit fails as `invalid_json`. A4 will show whether 4096 is enough.
- **The rate limit is per process.** Several uvicorn workers would each allow 10 calls a minute. Vigil runs one
  worker.
- **A follower waits as long as the leader takes**, which is bounded by 2 × timeout + 3 s.
- **The endpoint has no authentication.** It must not be exposed publicly with a key configured (README, A4).

### Interview questions

1. **How do you stop the model being steered by attacker-controlled text in the evidence?**
   Several layers, none of which is enough alone:
   - The system prompt is a constant that says the evidence is untrusted.
   - The evidence sits in one delimited block that cannot be closed early, because `<` and `>` are escaped
     inside it.
   - Every string is cut to 200 characters.
   - The model has no tools and its output changes nothing.
   - The output must pass the validator, so an answer that "obeys" by citing an invented IP is rejected
     (`test_a_model_that_obeys_the_injection_is_rejected`).

   What is *not* caught: a model persuaded to describe real evidence misleadingly, using only real identifiers.
   That is why the dashboard labels the output and says "verify before acting".

2. **How is the retry cap kept real?**
   httpx has no automatic retries, and there is no SDK. The loop in `_run` runs at most `MAX_ATTEMPTS = 2` times,
   and every attempt takes a slot from the same limiter, so retries also count toward the per-minute cap.
   Permanent errors (401, 403, 400 and so on) break out immediately. A provider asking for a wait longer than
   3 s also ends the loop, so a request never sits idle for long.

3. **What happens when two analysts click Analyse on the same incident at the same moment?**
   Both build the same bundle and so the same cache key. The first registers a `Future` in `_inflight` and makes
   the call. The second finds the key there and blocks on `fut.result()`. Both get the same analysis, the second
   marked `cached=true`, and one paid call is made (`test_concurrent_identical_requests_make_one_call`). The key
   includes the snapshot hash, so if the incident changed between the clicks, the second click makes its own
   call, which is correct.

4. **Why return 200 when the provider fails?**
   Because the user still gets a correct, clearly labelled answer: the template analysis, with a
   `fallback_reason`. Provider trouble is an expected state of an external dependency, not a server error.
   A 404 is kept for what really is a bad request: an unknown or merged-away incident.

5. **Why is the cache keyed by snapshot hash and not by incident ID?**
   Incident IDs restart at `IN-0001` after `/api/reset`, and a live incident keeps changing. A key of
   `(snapshot_hash, model, PROMPT_VERSION)` is correct for each of those cases:
   - a new incident that reuses an old ID has a new hash, so it is not served a stale answer;
   - a changed incident gets a fresh analysis;
   - changing the model or the prompt invalidates old answers automatically.

---

## Phase A3: dashboard section and Docker settings

### What was built

| File | Role |
|---|---|
| `web/src/lib/types.ts` | `Analysis`, `AnalysisResponse`, `FallbackReason`, `AnalysisPhase`, mirroring `vigil/analyst/schema.py`. |
| `web/src/lib/api.ts` | `api.analyseIncident(id, refresh)`: `POST /api/incidents/{id}/analysis?refresh=…`. |
| `web/src/components/analysis.tsx` | `AnalysisSection` (button, state machine, change detection) and `AnalysisView`. |
| `web/src/pages/Incidents.tsx` | Mounts `<AnalysisSection key={inc.id} incident={inc} />` above "Coordinated response". |
| `docker-compose.yml` | Passes `VIGIL_LLM_*` from the shell or a local `.env` as runtime `environment`, never as build args. |

### How it behaves

- **Only a click calls the API.** Nothing runs on mount, on incident updates or on a timer. Before the first
  click, the section says that nothing is sent until you click Analyse.
- **The section has four states.** In each state the button reads and does the following:

  | State | Button label | What clicking does |
  |---|---|---|
  | idle | *Analyse* | sends the first request |
  | loading | *Analysing…* (disabled) | nothing |
  | result | *Re-run* | sends `refresh=true` |
  | error | *Analyse* or *Re-run* | sends a new request |

  While a re-run is loading, the previous result stays visible but dimmed. A failed re-run shows the error above
  the previous result.
- **The source line** says either *LLM · \<model\>* or *Template · \<reason in words\>*, then latency or "cached",
  the attempt count if above 1, and the token total. It always adds a verify-before-acting note. For the LLM, the
  note says it was checked for unknown identifiers, not for truth.
- **Content shown:**
  - the summary;
  - the attack path, in order;
  - findings tagged *Observed* or *Inferred*;
  - next steps grouped by phase, sorted by priority;
  - uncertainties, plus a line for omitted alerts.
- **Every cited alert ID** is a link to `#/alerts/{id}`.
- **"Incident has changed since this analysis"** appears when the incident's `last_seen` or `alert_count`
  differs from the values recorded when the request was sent. The drawer already re-fetches the incident when
  either changes, so the warning appears live.
- **Switching incidents resets the section.** It is keyed by incident ID, so React mounts a fresh one. Late
  responses are dropped in two ways:
  - a request counter, bumped when the component unmounts, is checked before any state update;
  - a response whose `incident_id` does not match is ignored.
- **Model output is plain text.** Everything is rendered as React text children, which are escaped. There is no
  `dangerouslySetInnerHTML` and no Markdown rendering. Cited IDs go through `encodeURIComponent` in links.

### What was tested

Commands run on the development laptop (Windows 11, Node 24.13.0, Python 3.13.13):

```
cd web && npm run typecheck        # clean
cd web && npm run build            # ✓ built in 1.58s
docker compose config              # valid; VIGIL_LLM_* resolve to "" when unset
```

End to end against the real app, with no key set:

```
VIGIL_MODEL_DIR=<trained model> .venv/Scripts/python -m uvicorn vigil.api:app --port 8710
# speed 120, launched intrusion_chain through the API, waited for the incident
POST /api/incidents/IN-0001/analysis  → 200, source=template, fallback_reason=disabled, attempts=0, latency_ms=3
                                         5 attack-path steps, 8 findings, 9 next steps
POST /api/incidents/IN-9999/analysis  → 404
GET  /                                 → 200 (built dashboard served)
```

**Not yet checked by eye:** this session had no browser tool, so the rendered drawer has not been looked at.
The with-key check from the dashboard waits for a Groq key (A4).

### Known limits

- **The Docker image was not built in this phase.** Docker Desktop was not running (the engine pipe was missing)
  and the laptop was on battery, so only `docker compose config` was checked. `docker compose build` and an
  image inspection for secrets remain to do.
- The section is not covered by automated UI tests. The web project has no test runner, and adding one would be a
  new dependency. The behaviour above was checked by type-checking and by the API run, not by clicking.
- The changed-incident warning compares `last_seen` and `alert_count`. An alert that changes severity or gains
  evidence without either of those moving does not trigger it. The snapshot hash would catch that, but the hash
  is computed server-side and the drawer does not have it for the live incident.

### Interview questions

1. **How do you make sure the dashboard never spends money by itself?**
   The only call site of `api.analyseIncident` is the button's `onClick` in `AnalysisSection`. There is no
   effect, subscription or timer that calls it. The API function carries a comment saying so, to keep it that
   way.

2. **What stops a slow response for incident A from appearing on incident B?**
   The section is mounted with `key={incident.id}`, so switching incidents unmounts the old one. Its cleanup bumps
   a request counter, and every response handler checks that its own request number is still current before
   setting state. As a second guard, it checks that `data.incident_id` matches.

3. **How do you prevent XSS from model output, which itself may echo attacker-controlled text?**
   All output is rendered as React text children, which React escapes. There is no `dangerouslySetInnerHTML` and
   no Markdown or HTML rendering, and link targets are built only from validated alert IDs passed through
   `encodeURIComponent`.

4. **Why show "Incident has changed since this analysis" instead of re-running automatically?**
   A re-run can cost money, and live incidents change every few seconds during an attack. Re-running
   automatically would make one click into many paid calls. The warning tells the analyst that the analysis is
   stale and leaves the decision to them.

5. **How does the key get into the container without being in the image?**
   `docker-compose.yml` sets `VIGIL_LLM_*` under `environment:`, interpolated from the shell or a local `.env` at
   `docker compose up` time. They are not build args, and the Dockerfile never reads them, so `docker history`
   and the image layers contain no key. `.env` is in `.dockerignore` as well, so it is never copied into the
   build context.
