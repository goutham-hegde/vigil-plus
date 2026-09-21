# Model card

Vigil ships two separate pieces of modelling, and they answer different questions. This card describes both, what
they may be used for, and where they fail. The dashboard shows the same split: **Model → Simulation engine** and
**Model → LANL benchmark** (`#/model` and `#/model/benchmark`).

Every figure quoted anywhere in this repository is generated:

| what | written by | read by |
|---|---|---|
| `models/metrics.json` | `python -m vigil.train` | the Model page, the README |
| `models/benchmarks.json`, `docs/BENCHMARKS.md` | `python -m vigil.bench report --data lanl` | the benchmark tab, the README |

Neither file is edited by hand, and the tables in `README.md` are rewritten from them. If a number here and a number
in those files disagree, the generated file is right.

---

## 1. The detector in the product

**Task.** Score raw network, endpoint and application telemetry event by event, in a stream, and say which threat
class (if any) it belongs to.

**Inputs.** Raw sensor records only — a flow, an authentication attempt, a process launch, an HTTP request. Nothing
pre-aggregated. A streaming extractor (`vigil/features.py`) turns them into 44 features: 5-minute and 1-hour rolling
windows per source, per source–destination timing, destination prevalence across the fleet, and the source's role
from the asset inventory. Training replays telemetry through the same class that scores live traffic.

**Outputs.** A per-event verdict: `P(malicious)` and a class from a LightGBM multiclass model with temperature
scaling, or an isolation-forest anomaly score when no class fits. Alerts carry TreeSHAP attributions; anomalies carry
z-scores against the benign baseline.

**Training data.** Simulated. Train, validation and test come from *independent* simulation runs with different
seeds, attackers, victims, rates and times of day — never a random row split of one run, which would leak
near-identical neighbours of each attack into the test set. DNS tunnelling is withheld from training entirely and
appears only in the test run, as a generalisation check.

**Metrics.** Event-level scores and a full replay of the alerting pipeline: see the Model page, or `models/metrics.json`.

**Known limits.**
- **The data is simulated.** These numbers are an upper bound and a regression baseline. They are not evidence about
  real telemetry, and this card makes no claim that they transfer.
- Event-level scores count every event of an attack, including early ones that are genuinely ambiguous in isolation.
  Scenario detection and false alerts per hour matter more to an analyst.
- Asset role is a legitimate feature, so a compromised scanner or backup server is under-scored by construction.
- Three shortcuts that inflated earlier versions were found and removed: large uploads only in attacks, a malicious
  launcher always present, and external sources only in attacks. See the README's "Read these numbers with care".
- Analyst verdicts are appended to `data/feedback.jsonl`; retraining from them is a manual step, and no online
  learning happens.

---

## 2. The LANL benchmark

**Task.** Rank authentication events by how likely they are to be red-team activity, on the Los Alamos National
Laboratory *Comprehensive, Multi-Source Cyber-Security Events* collection: 1.05 B authentications over 58 days, with
702 events matched to the published red-team list.

**Why it exists.** The product's numbers come from a simulator. This benchmark measures the same class of approach on
a real enterprise network, against a real red team, with an evaluation protocol chosen before the results were seen.

**Protocol.**
- Splits are fixed by *time* in `configs/lanl.yaml` — train days 0–7, validation 8–11, test 12–29 — never a random
  row split. Days 30–57 have no red-team activity and, for most of them, no flow sensor.
- Scoring is hourly batch: a feature may use everything up to the end of the event's own hour and nothing after.
  `tests/test_bench_features.py` proves it by deleting future days and checking that no earlier feature changes.
- **Models never receive the label.** The runner rejects scoring SQL that mentions it and drops the column from
  every batch.
- Each run records its git SHA and library versions, and is keyed by a hash of its configuration.
- Intervals are cluster bootstraps resampled over users, so events from one account are not treated as independent.

**Metrics, in the order they should be read.** Average precision and recall at a daily alert budget (50, 100, 500
alerts a day) lead. ROC-AUC is reported because the literature reports it, and is never led with — see the confound
below.

### The confound, stated up front

Every one of the labelled red-team events is NTLM over a network logon, against a benign NTLM base rate of about 3%.
So the one-line rule `auth_type = 'NTLM'` is a near-perfect ranker by AUC while flagging a large fraction of the
network every single day. It is registered as a baseline (`ntlm_only`) so that the number comes from a run rather
than from arithmetic in a document, and **every table carries it**. Treat its AUC as the floor: a model scoring below
it has not beaten a protocol check. Any model given `auth_type` as a feature must be checked against it, or it gets
credit for learning one protocol.

### What the benchmark found

The current tables are in [`docs/BENCHMARKS.md`](BENCHMARKS.md) and on the benchmark tab. The findings they support:

- **No unsupervised model tested beats the protocol control.** A novelty heuristic, a graph embedding, a density-ratio
  GBM and an isolation forest were all measured. The control takes the best AUC *and* the best recall at every alert
  budget while being, by construction, not a detector.
- **AP and the budget metric disagree, and that is the point.** The isolation forest takes the best unsupervised AP
  and still scores zero at 50, 100 and 500 alerts a day: it ranks positives above the bulk without putting a single
  one near the top of any day. AP hides that; the budget metric exists to expose it.
- **Novelty is a real signal and still too coarse to use.** Red-team logons are first-contact user→host edges about
  120× more often than benign ones — and the network produces roughly 18,000 first-contact logons a day anyway, so a
  100-alert budget buys a fraction of one tie group. Ranking *within* that block is the actual modelling problem.
- **The supervised model recognises one attacker, not lateral movement.** `gbm_supervised` is the only model that
  catches anything inside a budget, and every catch in every variant is the single host that also supplies most of
  its training positives; the other red-team source hosts never reach the top 500 of their day. It is marked † and is
  not an upper bound on detection.

**Known limits.**
- **Validation numbers are not results.** Thresholds and calibration are fitted there and one host's burst dominates
  the window, so val runs far above test for the same model. Quote the test split.
- The supervised protocol holds out by *time*. Holding out by attacker host would be fairer, but with four red-team
  source hosts and most training labels on one of them there is not enough data to do it.
- 702 labelled events out of 1.05 B is roughly 1 in 1.5 M, and the test window holds 386 of them. Confidence
  intervals are wide; read them, not just the point estimates.
- The red-team list is the *ground truth that was published*. Unlabelled malicious activity in the same window would
  count as a false positive here.
- The labelled events carry other artefacts besides NTLM: all are logons, and the red-team source hosts have no
  process telemetry. Ablations that drop those features are reported alongside the unablated runs.
- Published figures from other papers are in `configs/published_baselines.yaml` with their protocol differences
  noted. They are context, not a head-to-head: none of them share this one's splits, granularity and metric set.

**Data handling.** The LANL collection is not redistributable. Raw and Parquet copies stay outside the repository
(`C:\data\lanl`), `*.gz` and `runs/` are gitignored, and the data card in `docs/data/` contains counts only — never
records.

---

## Out of scope for both

Neither model is a deployable detector. Vigil is a portfolio and research project: the product model is trained on
simulated data, and the benchmark's headline result is a negative one. Do not use either to make a security decision
about a real network, and do not quote a number from here without the split, the control row and the interval that
came with it.

## Reproducing

```bash
.venv/Scripts/python -m vigil.train                      # rewrites models/metrics.json
.venv/Scripts/python -m vigil.bench run <experiment>     # one benchmark run under runs/
.venv/Scripts/python -m vigil.bench report --data lanl   # rewrites docs/BENCHMARKS.md + models/benchmarks.json
```

Training is deterministic for a given seed. `--quick` exists for CI and tests; reported numbers come from full runs.
`docs/HANDOFF.md` carries the current benchmark state and the exact commands.
