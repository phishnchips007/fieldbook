import { CircleAlert, CircleCheck, FileSearch, LoaderCircle, PenLine, Wrench, type LucideIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, REPLAY, type Rejected, type Run, type RunSummary, type Scan, type TraceStep } from './api'
import { startRun, useLiveRun, watchRun } from './runs'
import { Explain } from './ui'

const STEP: Record<TraceStep['step'], { title: string; icon: LucideIcon }> = {
  retrieve: { title: 'Searched the standards', icon: FileSearch },
  write: { title: 'Wrote the claims', icon: PenLine },
  repair: { title: 'Repaired the rejected claims, once', icon: Wrench },
  report: { title: 'Saved the report', icon: CircleCheck },
}
const usd = (n: number | null | undefined) => (n == null ? 'price unknown' : `$${n < 0.01 ? n.toFixed(4) : n.toFixed(2)}`)
const num = (n: number) => n.toLocaleString()

export function Activity({ scan }: { scan: Scan | null }) {
  const live = useLiveRun()
  const [runs, setRuns] = useState<RunSummary[] | null>(null)
  const [picked, setPicked] = useState<string | null>(null)
  const [run, setRun] = useState<Run | null>(null)
  const [error, setError] = useState<string | null>(null)
  const liveHere = live && live.scanId === scan?.id ? live : null
  const running = liveHere?.status === 'running'

  // The run list is refreshed whenever a run for this scan finishes.
  useEffect(() => {
    if (!scan) return
    api.runs(scan.id).then(setRuns, () => setError("Couldn't load the analyst runs."))
  }, [scan, liveHere?.status])

  const shown = picked ?? (liveHere ? liveHere.runId : runs?.[0]?.run_id) ?? null
  useEffect(() => {
    if (!shown || (liveHere?.runId === shown && liveHere.status === 'running')) return setRun(null)
    api.run(shown).then(setRun, () => setRun(null))
  }, [shown, liveHere?.runId, liveHere?.status])

  if (!scan) return <p className="surface px-6 py-16 text-center">Run a survey first. The analyst works from its results.</p>

  const start = async () => {
    setError(null)
    setPicked(null)
    try {
      const r = REPLAY ? await watchRun(scan.id, shown!) : await startRun(scan.id)
      if (r.status === 'failed') setError(`The analyst stopped: ${r.reason}`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The analyst failed to start.')
    }
  }

  const steps = run?.run_id === shown ? run.trace : liveHere?.runId === shown ? liveHere.steps : []
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        {runs && runs.length > 0 && (
          <label className="flex items-center gap-2 text-[13px]">
            Run
            <select
              value={shown ?? ''}
              onChange={(e) => setPicked(e.target.value)}
              className="rounded-lg border border-line bg-card px-2 py-1.5 text-fg"
            >
              {liveHere?.status === 'running' && !REPLAY && <option value={liveHere.runId}>In progress…</option>}
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {new Date(r.created_at).toLocaleString()} · {r.claims} claims, {r.rejected} rejected · {usd(r.cost_usd)}
                </option>
              ))}
            </select>
          </label>
        )}
        <button onClick={start} disabled={running || (REPLAY && !shown)} className="inline-flex items-center gap-2 rounded-[10px] bg-ink px-4 py-1.5 text-sm font-medium text-card disabled:opacity-60">
          {running && <LoaderCircle aria-hidden size={15} className="animate-spin" />}
          {REPLAY ? (running ? 'Replaying…' : 'Replay this run') : running ? 'The analyst is working…' : 'Run the analyst (paid call)'}
        </button>
        <Explain title="What this page shows">
          Everything the AI analyst did, step by step: what it searched for, what it wrote, which sentences the validator rejected and
          why, and what each model call cost. There is no hidden reasoning to show: the model only writes claims, and every claim is
          checked. Prompts are logged as a fingerprint and size only, never the text.
        </Explain>
      </div>

      {error && <p role="alert" className="rounded-xl border border-exposure/30 bg-exposure/5 px-4 py-3 text-fg">{error}</p>}
      {runs === null && !error && <p className="surface px-6 py-16 text-center">Loading the runs…</p>}
      {runs?.length === 0 && !liveHere && (
        <section className="surface grid place-items-center px-6 py-16 text-center">
          <div className="max-w-md">
            <h2 className="font-serif text-2xl font-normal">The analyst hasn't run on this survey yet</h2>
            <p className="mt-2">
              Running it makes a paid call with your own Anthropic key. On the 8 lab services it took about 100 seconds and
              cost about $0.40; the exact cost of each run is shown here. You'll watch each step as it happens, including any sentence the validator rejects.
            </p>
          </div>
        </section>
      )}

      {shown && (
        <section aria-label="Run trace" aria-live="polite" className="surface overflow-hidden">
          {run && <Totals run={run} />}
          <ol>
            {steps.map((s, k) => (
              <Step key={k} s={s} />
            ))}
            {liveHere?.runId === shown && liveHere.status === 'running' && (
              <li className="flex items-center gap-3 border-t border-line px-6 py-4 text-[14px] text-fg-3 first:border-t-0">
                <LoaderCircle aria-hidden size={16} className="animate-spin" />
                {steps.length ? 'Working on the next step…' : 'Starting…'}
              </li>
            )}
            {liveHere?.runId === shown && liveHere.status === 'failed' && (
              <li className="flex items-center gap-3 border-t border-line px-6 py-4 text-[14px] text-exposure">
                <CircleAlert aria-hidden size={16} />
                Stopped: {liveHere.reason}. Nothing was saved, and the next run can start.
              </li>
            )}
          </ol>
        </section>
      )}
    </div>
  )
}

function Totals({ run }: { run: Run }) {
  const tin = run.usage.reduce((n, u) => n + u.input_tokens, 0)
  const tout = run.usage.reduce((n, u) => n + u.output_tokens, 0)
  const secs = (Date.parse(run.finished_at) - Date.parse(run.started_at)) / 1000
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-3 border-b border-line bg-paper px-6 py-4 sm:grid-cols-4">
      {[
        ['Took', `${secs.toFixed(0)} s`],
        ['Model calls', `${run.usage.length} · ${[...new Set(run.usage.map((u) => u.model))].join(', ')}`],
        ['Tokens', `${num(tin)} in · ${num(tout)} out`],
        ['Cost', `${usd(run.cost_usd)} at list price`],
      ].map(([k, v]) => (
        <div key={k}>
          <dt className="text-xs text-fg-3">{k}</dt>
          <dd className="figure mt-0.5 text-[14px] text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function Step({ s }: { s: TraceStep }) {
  const { title, icon: Icon } = STEP[s.step]
  return (
    <li className="grid grid-cols-[24px_minmax(0,1fr)] gap-3 border-t border-line px-6 py-4 first:border-t-0">
      <Icon aria-hidden size={18} className="mt-0.5 text-fg-2" />
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4">
          <h3 className="text-[15px] font-medium text-fg">{title}</h3>
          <span className="figure text-xs text-fg-3">
            {new Date(s.finished_at).toLocaleTimeString()} · {(s.duration_ms / 1000).toFixed(1)} s
          </span>
        </div>
        <Detail s={s} />
      </div>
    </li>
  )
}

function Detail({ s }: { s: TraceStep }) {
  if (s.step === 'retrieve')
    return (
      <ul className="mt-2 space-y-2 text-[13px]">
        {s.searches.map((q) => (
          <li key={q.query}>
            <span className="figure text-fg">“{q.query}”</span>
            {q.passages.length ? (
              <ul className="mt-1 space-y-0.5 pl-4 text-fg-2">
                {q.passages.map((p) => (
                  <li key={p.id}>
                    {p.publisher} · {p.title.split(':')[0]} · {p.section.slice(0, 60)}
                    {p.status === 'draft' && <span className="ml-2 rounded border border-review/40 px-1 text-xs text-review">draft</span>}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="pl-4 text-review">Nothing good enough to cite: the analyst must say so instead of advising.</p>
            )}
          </li>
        ))}
      </ul>
    )
  if (s.step === 'report')
    return (
      <p className="mt-1 text-[13px]">
        {s.claims} claims in the report: {s.accepted} accepted, {s.rejected} still rejected and shown struck through. {s.passages_cited}{' '}
        standards passages cited.
      </p>
    )
  return (
    <>
      <p className="mt-1 text-[13px]">
        {s.step === 'write'
          ? `${s.claims} claims written: ${s.accepted} accepted by the validator, ${s.rejected.length} rejected.`
          : `${s.asked} rejected claims sent back with the validator's reasons; ${s.accepted} of the ${s.returned} rewrites were accepted.`}
      </p>
      <p className="figure mt-1 text-xs text-fg-3">
        {s.model} · {num(s.input_tokens)} tokens in, {num(s.output_tokens)} out · {usd(s.cost_usd)} · prompt {s.prompt_sha256.slice(0, 12)} (
        {num(s.prompt_chars)} characters)
      </p>
      {s.rejected.length > 0 && <RejectedList items={s.rejected} />}
    </>
  )
}

function RejectedList({ items }: { items: Rejected[] }) {
  return (
    <ul className="mt-3 space-y-2">
      {items.map((c) => (
        <li key={c.id} className="rounded-xl border border-exposure/25 bg-exposure/5 px-3 py-2 text-[13px]">
          <p className="text-fg-3">
            {c.service} · {c.lane === 'hndl' ? 'key exchange' : 'authentication'} · {c.kind}
          </p>
          <p className="mt-0.5 text-fg line-through decoration-exposure/60">{c.text}</p>
          <p className="mt-1 text-exposure">Rejected: {c.problems.join('; ')}</p>
        </li>
      ))}
    </ul>
  )
}
