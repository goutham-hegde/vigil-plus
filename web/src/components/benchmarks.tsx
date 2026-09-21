import { FlaskConical } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { Benchmarks, BenchmarkSplit, MetricCell } from '../lib/types'
import { num } from '../lib/format'
import { AlertBudgetChart, type BudgetRow } from './charts'
import { Card, CardHeader, Empty, Mono, Stat } from './ui'

const COLUMNS: [string, string][] = [
  ['ap', 'AP'],
  ['roc_auc', 'ROC-AUC'],
  ['recall@50/day', '@50/day'],
  ['recall@100/day', '@100/day'],
  ['recall@500/day', '@500/day'],
  ['tpr@fpr=0.0001', 'TPR @1e-4'],
]
const BUDGETS = [50, 100, 500]
const BUDGET_KEYS = BUDGETS.map((b) => `recall@${b}/day`)
const CONTROL = 'ntlm_only'

/** Three decimals, or two significant digits once a value is too small for that.
 *  Average precision against a 1-in-276,000 positive rate lives near 1e-4, and
 *  "0.000" would hide the whole result. Mirrors `_fmt` in `vigil/bench/report.py`. */
function fmt(v: number | null | undefined): string {
  if (v === null || v === undefined || Number.isNaN(v)) return 'n/a'
  if (v === 0) return '0'
  return Math.abs(v) >= 0.005 ? v.toFixed(3) : v.toExponential(1)
}

function paramLabel(params: Record<string, unknown>): string | null {
  const parts = Object.entries(params).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : String(v)}`)
  return parts.length ? parts.join(' · ') : null
}

const metric = (split: BenchmarkSplit | undefined, key: string): MetricCell | undefined => split?.metrics[key]

function Cell({ cell }: { cell: MetricCell | undefined }) {
  if (!cell) return <td className="px-2 py-2 text-right text-ink-3">—</td>
  return (
    <td className="px-2 py-2 text-right whitespace-nowrap">
      <span className={cell.mean ? 'text-ink' : 'text-ink-3'}>{fmt(cell.mean)}</span>
      {cell.std !== null && <span className="text-ink-3"> ± {fmt(cell.std)}</span>}
      {cell.lo !== null && (
        <span className="block text-[10px] text-ink-3">
          [{fmt(cell.lo)}, {fmt(cell.hi)}]
        </span>
      )}
    </td>
  )
}

export function BenchmarkPanel({ bench }: { bench: Benchmarks }) {
  const [split, setSplit] = useState('test')
  const splits = useMemo(
    () => [...new Set(bench.experiments.flatMap((e) => Object.keys(e.splits)))].sort((a, b) => Number(a !== 'test') - Number(b !== 'test')),
    [bench],
  )
  const rows = useMemo(
    () => bench.experiments.filter((e) => split in e.splits)
      .sort((a, b) => (metric(b.splits[split], 'ap')?.mean ?? 0) - (metric(a.splits[split], 'ap')?.mean ?? 0)),
    [bench, split],
  )

  if (!rows.length) {
    return <Empty icon={FlaskConical} title="No completed benchmark runs" body="Run `python -m vigil.bench run <model>` then `python -m vigil.bench report --data lanl`." />
  }

  // Every model scores the whole window, so the reference counts are whatever the
  // fullest run saw; the report flags anything below that as not comparable.
  const ref = rows.map((e) => e.splits[split]).reduce((a, b) => (b.events_scored > a.events_scored ? b : a))
  const control = rows.find((e) => e.experiment === CONTROL && !paramLabel(e.params))
  const controlAuc = metric(control?.splits[split], 'roc_auc')
  const unsupervised = rows.filter((e) => !e.supervised && e.experiment !== CONTROL && e.experiment !== 'random')
  const bestAp = unsupervised[0]
  const bestBudget = [...unsupervised].sort(
    (a, b) => (metric(b.splits[split], 'recall@100/day')?.mean ?? 0) - (metric(a.splits[split], 'recall@100/day')?.mean ?? 0),
  )[0]

  const chartRows: BudgetRow[] = rows
    .filter((e) => !paramLabel(e.params))
    .map((e) => ({
      key: e.experiment,
      name: e.experiment,
      label: (
        <>
          {e.experiment}
          {e.supervised && <span className="text-ink-3"> †</span>}
        </>
      ),
      values: BUDGET_KEYS.map((k) => metric(e.splits[split], k)?.mean ?? null),
    }))
    .sort((a, b) => Math.max(...b.values.map((v) => v ?? 0)) - Math.max(...a.values.map((v) => v ?? 0)))

  const ablations = rows
    .filter((e) => paramLabel(e.params))
    .map((e) => ({ variant: e, base: rows.find((b) => b.experiment === e.experiment && !paramLabel(b.params)) }))

  return (
    <div className="space-y-4">
      <Card className="grid grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-line max-lg:[&>*]:border-b max-lg:[&>*]:border-line">
        <Stat
          label="Best AP, unsupervised"
          value={fmt(metric(bestAp?.splits[split], 'ap')?.mean)}
          sub={bestAp ? bestAp.experiment : '—'}
        />
        <Stat
          label="Best recall @100/day"
          value={fmt(metric(bestBudget?.splits[split], 'recall@100/day')?.mean)}
          sub={bestBudget ? bestBudget.experiment : '—'}
        />
        <Stat
          label="Protocol control AUC"
          value={fmt(controlAuc?.mean)}
          sub="NTLM alone, no model"
        />
        <Stat
          label="Positive rate"
          value={`1 in ${num(Math.round(ref.events_scored / Math.max(ref.n_positive, 1)))}`}
          sub={`${num(ref.n_positive)} of ${num(ref.events_scored)} events`}
        />
      </Card>

      {controlAuc && (
        <div className="rounded-xl border border-[#f2e3bd] bg-[#fdf9ef] px-4 py-3 text-[13px] leading-relaxed text-ink-2">
          <p className="font-medium text-ink">Read the control row first.</p>
          <p className="mt-1">
            Every labelled red-team event in this collection is NTLM/Network, so the one-line rule{' '}
            <Mono>auth_type = 'NTLM'</Mono> scores ROC-AUC {fmt(controlAuc.mean)} while flagging a large fraction of
            the network every day. Treat that figure as the floor, not a target: a model below it has not beaten a
            protocol check, and AUC at this class imbalance flatters everything. AP and recall at a daily alert budget
            are the metrics that separate these models.
          </p>
        </div>
      )}

      {split !== 'test' && (
        <div className="rounded-xl border border-[#f2e3bd] bg-[#fdf9ef] px-4 py-3 text-[13px] leading-relaxed text-ink-2">
          <p className="font-medium text-ink">Validation numbers are not results.</p>
          <p className="mt-1">
            Thresholds and calibration are fitted on this window, and one host's burst dominates it, so every model
            scores far better here than on the test window. It is shown for completeness; quote the test split.
          </p>
        </div>
      )}

      <Card>
        <CardHeader
          title="Recall at a daily alert budget"
          hint="How many red-team events land in the top N of a day's ranking — the metric an analyst's queue actually imposes"
          action={
            splits.length > 1 && (
              <div role="radiogroup" aria-label="Evaluation split" className="inline-flex h-7 items-center rounded-lg bg-subtle p-0.5 text-xs">
                {splits.map((s) => (
                  <button
                    key={s}
                    role="radio"
                    aria-checked={s === split}
                    onClick={() => setSplit(s)}
                    className={s === split ? 'h-6 rounded-md bg-surface px-2 font-medium text-ink shadow-card' : 'h-6 rounded-md px-2 text-ink-3 hover:text-ink-2'}
                  >
                    {s}
                  </button>
                ))}
              </div>
            )
          }
        />
        <div className="px-4 py-4">
          <AlertBudgetChart rows={chartRows} budgets={BUDGETS} />
        </div>
      </Card>

      <Card>
        <CardHeader
          title={`Full table · ${split} (days ${ref.days[0]}–${ref.days[1] - 1})`}
          hint={`${num(ref.n_positive)} red-team events among ${num(ref.events_scored)} scored authentications · brackets are 95% bootstrap intervals over users, ± is the spread across seeds`}
        />
        <div className="overflow-x-auto scroll-thin">
          <table className="w-full min-w-[720px] text-left text-[13px]">
            <thead className="border-b border-line bg-subtle/50 text-[11px] text-ink-3">
              <tr>
                <th className="px-4 py-2 font-medium">Model</th>
                <th className="px-2 py-2 text-right font-medium">Seeds</th>
                {COLUMNS.map(([k, label]) => (
                  <th key={k} className="px-2 py-2 text-right font-medium whitespace-nowrap">{label}</th>
                ))}
              </tr>
            </thead>
            <tbody className="tnum divide-y divide-line">
              {rows.map((e) => {
                const variant = paramLabel(e.params)
                return (
                  <tr key={e.experiment + JSON.stringify(e.params)} className={e.experiment === CONTROL ? 'bg-subtle/40' : undefined}>
                    <td className="px-4 py-2">
                      <span className="font-medium">{e.experiment}</span>
                      {e.supervised && <span className="ml-1 text-ink-3" title="Trained on red-team labels">†</span>}
                      {e.experiment === CONTROL && <span className="ml-2 text-[11px] text-ink-3">confound control</span>}
                      {variant && <span className="block text-[11px] break-words text-ink-3">{variant}</span>}
                    </td>
                    <td className="px-2 py-2 text-right text-ink-3">{e.seeds.length}</td>
                    {COLUMNS.map(([k]) => (
                      <Cell key={k} cell={metric(e.splits[split], k)} />
                    ))}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        {rows.some((e) => e.supervised) && (
          <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-ink-3">
            † Trained on red-team labels from an earlier window of the same exercise. It measures how well a model
            recognises an attacker already seen labelled, not how well it detects a new one — a deployment facing a new
            intrusion has no such labels.
          </p>
        )}
      </Card>

      {ablations.length > 0 && (
        <Card>
          <CardHeader title="Ablations" hint="What each model loses when features are removed, against its own full-feature run" />
          <div className="overflow-x-auto scroll-thin">
            <table className="w-full min-w-[560px] text-left text-[13px]">
              <thead className="border-b border-line bg-subtle/50 text-[11px] text-ink-3">
                <tr>
                  <th className="px-4 py-2 font-medium">Model</th>
                  <th className="px-3 py-2 font-medium">Removed</th>
                  <th className="px-2 py-2 text-right font-medium">AP</th>
                  <th className="px-2 py-2 text-right font-medium">vs full</th>
                  <th className="px-2 py-2 text-right font-medium">@100/day</th>
                  <th className="px-4 py-2 text-right font-medium">vs full</th>
                </tr>
              </thead>
              <tbody className="tnum divide-y divide-line">
                {ablations.map(({ variant, base }) => {
                  const ratio = (key: string) => {
                    const b = metric(base?.splits[split], key)?.mean
                    const v = metric(variant.splits[split], key)?.mean
                    if (!b || v === undefined || v === null) return '—'
                    return `${(v / b).toFixed(2)}×`
                  }
                  return (
                    <tr key={variant.experiment + JSON.stringify(variant.params)}>
                      <td className="px-4 py-2 whitespace-nowrap">
                        {variant.experiment}
                        {variant.supervised && <span className="ml-1 text-ink-3">†</span>}
                      </td>
                      <td className="px-3 py-2 text-[11px] break-words text-ink-2">{paramLabel(variant.params)}</td>
                      <td className="px-2 py-2 text-right">{fmt(metric(variant.splits[split], 'ap')?.mean)}</td>
                      <td className="px-2 py-2 text-right text-ink-3">{ratio('ap')}</td>
                      <td className="px-2 py-2 text-right">{fmt(metric(variant.splits[split], 'recall@100/day')?.mean)}</td>
                      <td className="px-4 py-2 text-right text-ink-3">{ratio('recall@100/day')}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {bench.published.length > 0 && (
        <Card>
          <CardHeader
            title="Published results on this dataset"
            hint="Protocols differ between papers and from this benchmark; each row says how. Context, not a head-to-head."
          />
          <div className="overflow-x-auto scroll-thin">
            <table className="w-full min-w-[620px] text-left text-[13px]">
              <thead className="border-b border-line bg-subtle/50 text-[11px] text-ink-3">
                <tr>
                  <th className="px-4 py-2 font-medium">Work</th>
                  <th className="px-2 py-2 font-medium">Metric</th>
                  <th className="px-2 py-2 text-right font-medium">Value</th>
                  <th className="px-4 py-2 font-medium">Protocol notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {bench.published.map((p) => (
                  <tr key={`${p.work}-${p.metric}`}>
                    <td className="px-4 py-2.5 align-top">{p.work}</td>
                    <td className="px-2 py-2.5 align-top whitespace-nowrap text-ink-2">{p.metric}</td>
                    <td className="tnum px-2 py-2.5 text-right align-top font-medium">{p.value}</td>
                    <td className="px-4 py-2.5 text-xs leading-relaxed text-ink-3">{p.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader title="How to read these numbers" />
        <ul className="list-disc space-y-1.5 py-4 pr-4 pl-8 text-[13px] leading-relaxed text-ink-2">
          <li>
            Every figure comes from a completed run under <Mono>runs/</Mono> via{' '}
            <Mono>python -m vigil.bench report</Mono>; nothing here is typed by hand. Runs record their git SHA, and
            models never receive the label column — the runner rejects SQL that mentions it.
          </li>
          <li>
            <strong>AP and alert-budget recall lead; ROC-AUC follows.</strong> At one positive in{' '}
            {num(Math.round(ref.events_scored / Math.max(ref.n_positive, 1)))} events, AUC stays near 1 for rankings
            that put nothing useful in front of an analyst.
          </li>
          <li>
            A model can take the best AP and still score <strong>zero</strong> at every alert budget: it ranks positives
            above the bulk without putting a single one near the top. That gap is what the budget metric exists to
            expose.
          </li>
          <li>
            Recall at a budget averages over tied scores, because coarse heuristics tie thousands of events a day and
            row order must not decide the result.
          </li>
          <li>
            Splits are fixed by time, never by a random row split, and the training window is excluded. Intervals are
            cluster bootstraps resampled over users, so events from one account are not treated as independent.
          </li>
        </ul>
      </Card>
    </div>
  )
}
