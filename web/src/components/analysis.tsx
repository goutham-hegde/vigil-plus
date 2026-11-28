import clsx from 'clsx'
import { AlertTriangle, FileText, RefreshCw, Sparkles } from 'lucide-react'
import { motion } from 'motion/react'
import { useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../lib/api'
import type { AnalysisPhase, AnalysisResponse, FallbackReason, Incident } from '../lib/types'
import { Button, spring } from './ui'

// Everything the model wrote is rendered as plain React text (escaped), never as HTML.

const REASON_LABEL: Record<FallbackReason, string> = {
  disabled: 'LLM not configured',
  timeout: 'LLM timed out',
  provider_error: 'LLM provider error',
  rate_limited: 'LLM rate limit reached',
  invalid_json: 'LLM returned invalid JSON',
  schema_error: 'LLM answer failed the schema check',
  grounding_error: 'LLM answer cited evidence that does not exist',
}

const PHASES: { key: AnalysisPhase; label: string }[] = [
  { key: 'contain', label: 'Contain' },
  { key: 'investigate', label: 'Investigate' },
  { key: 'remediate', label: 'Remediate' },
]

type State =
  | { kind: 'idle' }
  | { kind: 'loading'; previous?: Done }
  | { kind: 'error'; message: string; previous?: Done }
  | Done
type Done = { kind: 'result'; data: AnalysisResponse; stamp: string }

const stampOf = (inc: Pick<Incident, 'last_seen' | 'alert_count'>) => `${inc.last_seen}-${inc.alert_count}`

/**
 * The AI analysis of one incident. Mount it with `key={incident.id}` so switching incidents starts fresh.
 * It never calls the API on its own: only the button does.
 */
export function AnalysisSection({ incident }: { incident: Incident }) {
  const [state, setState] = useState<State>({ kind: 'idle' })
  const request = useRef(0)
  const id = incident.id

  // A response that arrives after the drawer moved to another incident (or closed) is dropped.
  useEffect(() => () => {
    request.current += 1
  }, [])

  const run = (refresh: boolean) => {
    const mine = ++request.current
    const stamp = stampOf(incident)
    const previous = state.kind === 'result' ? state : undefined
    setState({ kind: 'loading', previous })
    api
      .analyseIncident(id, refresh)
      .then((data) => {
        if (request.current === mine && data.incident_id === id) setState({ kind: 'result', data, stamp })
      })
      .catch((err: unknown) => {
        if (request.current !== mine) return
        const message = err instanceof ApiError ? `${err.status}: ${err.message}` : 'Could not reach the API.'
        setState({ kind: 'error', message, previous })
      })
  }

  const shown = state.kind === 'result' ? state : state.kind === 'idle' ? undefined : state.previous
  const loading = state.kind === 'loading'
  const changed = shown !== undefined && shown.stamp !== stampOf(incident)

  return (
    <section className="border-b border-line px-6 py-5">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h3 className="flex items-center gap-1.5 text-xs font-medium text-ink-3">
          <Sparkles size={12} />AI analysis
        </h3>
        <Button
          size="sm"
          variant={shown ? 'ghost' : 'secondary'}
          icon={shown ? RefreshCw : Sparkles}
          disabled={loading}
          onClick={() => run(shown !== undefined)}
        >
          {loading ? 'Analysing…' : shown ? 'Re-run' : 'Analyse'}
        </Button>
      </div>

      {state.kind === 'idle' && (
        <p className="text-[13px] text-ink-3">
          Ask the analyst model for a summary, attack path and next steps, grounded in this incident's alerts. Nothing
          is sent until you click Analyse.
        </p>
      )}
      {loading && !shown && <p className="animate-pulse text-[13px] text-ink-3">Gathering evidence and asking the model…</p>}
      {state.kind === 'error' && (
        <p role="alert" className="mb-3 flex items-start gap-1.5 text-[13px] text-[#b42b2b]">
          <AlertTriangle size={14} className="mt-0.5 shrink-0" />Analysis failed ({state.message}).
        </p>
      )}
      {shown && <AnalysisView data={shown.data} changed={changed} dimmed={loading} />}
    </section>
  )
}

function AnalysisView({ data, changed, dimmed }: { data: AnalysisResponse; changed: boolean; dimmed: boolean }) {
  const a = data.analysis
  const steps = [...a.next_steps].sort((x, y) => x.priority - y.priority)
  return (
    <motion.div
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: dimmed ? 0.5 : 1, y: 0 }}
      transition={spring}
      className="space-y-4"
    >
      <SourceLine data={data} />
      {changed && (
        <p className="flex items-center gap-1.5 rounded-lg bg-[#fdf7e8] px-2.5 py-1.5 text-xs text-[#8a5d00]">
          <AlertTriangle size={13} className="shrink-0" />Incident has changed since this analysis. Re-run to include new alerts.
        </p>
      )}

      <p className="text-[13px] leading-relaxed text-ink">{a.summary}</p>

      <div>
        <h4 className="mb-2 text-[11px] font-medium tracking-wide text-ink-3 uppercase">Attack path</h4>
        <ol className="space-y-2">
          {[...a.attack_path].sort((x, y) => x.order - y.order).map((s) => (
            <li key={`${s.order}-${s.tactic}`} className="flex gap-2.5 text-[13px]">
              <span className="tnum mt-px grid size-5 shrink-0 place-items-center rounded-full bg-subtle text-[11px] text-ink-2">{s.order}</span>
              <div className="min-w-0">
                <span className="font-medium text-ink">{s.tactic}</span>
                <span className="text-ink-2"> · {s.description}</span>
                <Cites ids={s.alert_ids} />
              </div>
            </li>
          ))}
        </ol>
      </div>

      <div>
        <h4 className="mb-2 text-[11px] font-medium tracking-wide text-ink-3 uppercase">Findings</h4>
        <ul className="space-y-2">
          {a.findings.map((f, i) => (
            <li key={i} className="text-[13px]">
              <span
                className={clsx(
                  'mr-1.5 inline-block rounded px-1.5 py-px text-[10px] font-medium tracking-wide uppercase',
                  f.basis === 'observed' ? 'bg-subtle text-ink-2' : 'bg-accent-soft text-accent',
                )}
              >
                {f.basis === 'observed' ? 'Observed' : 'Inferred'}
              </span>
              <span className="text-ink">{f.claim}</span>
              <Cites ids={f.alert_ids} />
            </li>
          ))}
        </ul>
      </div>

      <div>
        <h4 className="mb-2 text-[11px] font-medium tracking-wide text-ink-3 uppercase">Suggested next steps</h4>
        <div className="space-y-2.5">
          {PHASES.map(({ key, label }) => {
            const items = steps.filter((s) => s.phase === key)
            if (!items.length) return null
            return (
              <div key={key}>
                <p className="mb-1 text-xs font-medium text-ink-2">{label}</p>
                <ul className="space-y-1">
                  {items.map((s, i) => (
                    <li key={i} className="flex gap-2 text-[13px]">
                      <span className="tnum w-4 shrink-0 text-right text-[11px] leading-5 text-ink-3">{s.priority}</span>
                      <span className="min-w-0 text-ink-2">
                        {s.action}
                        <Cites ids={s.alert_ids} />
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )
          })}
        </div>
      </div>

      {(a.uncertainties.length > 0 || data.omitted_alerts > 0 || data.trimmed_for_size) && (
        <div>
          <h4 className="mb-2 text-[11px] font-medium tracking-wide text-ink-3 uppercase">Uncertainties</h4>
          <ul className="list-disc space-y-1 pl-4 text-[13px] text-ink-2">
            {data.omitted_alerts > 0 && (
              <li>{data.omitted_alerts} alert{data.omitted_alerts === 1 ? ' was' : 's were'} left out of the evidence.</li>
            )}
            {data.trimmed_for_size && (
              <li>The evidence was cut to fit the model's request size limit: fewer raw events and feature explanations per alert.</li>
            )}
            {a.uncertainties.map((u, i) => <li key={i}>{u}</li>)}
          </ul>
        </div>
      )}
    </motion.div>
  )
}

function SourceLine({ data }: { data: AnalysisResponse }) {
  const llm = data.source === 'llm'
  const details = [
    data.cached ? 'cached' : `${(data.latency_ms / 1000).toFixed(1)} s`,
    data.attempts > 1 ? `${data.attempts} attempts` : null,
    data.input_tokens != null && data.output_tokens != null ? `${data.input_tokens + data.output_tokens} tokens` : null,
  ].filter(Boolean)
  return (
    <div className="rounded-lg border border-line bg-subtle px-3 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className={clsx('inline-flex items-center gap-1 font-medium', llm ? 'text-accent' : 'text-ink-2')}>
          {llm ? <Sparkles size={12} /> : <FileText size={12} />}
          {llm ? `LLM · ${data.model}` : `Template · ${REASON_LABEL[data.fallback_reason ?? 'disabled']}`}
        </span>
        <span className="text-ink-3">{details.join(' · ')}</span>
      </div>
      <p className="mt-1 text-ink-3">
        {llm
          ? 'Advisory only. Generated by a language model and checked for unknown identifiers, not for truth. Verify against the alerts before acting.'
          : 'Built from Vigil\'s own detections and fixed playbooks; no language model reviewed this incident. Verify before acting.'}
      </p>
    </div>
  )
}

function Cites({ ids }: { ids: string[] }) {
  return (
    <span className="ml-1.5 inline-flex flex-wrap gap-1 align-baseline">
      {ids.map((id) => (
        <a key={id} href={`#/alerts/${encodeURIComponent(id)}`} className="font-mono text-[11px] text-ink-3 hover:text-ink hover:underline">
          {id}
        </a>
      ))}
    </span>
  )
}
