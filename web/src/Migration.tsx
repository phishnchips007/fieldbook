import { ChevronDown, ExternalLink } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, REPLAY, type Claim, type Observation, type Passage, type Plan, type PlanItem, type PlanSource, type RecommendationEval, type Scan } from './api'
import { startRun, useLiveRun } from './runs'
import { Explain } from './ui'

const LANES = {
  hndl: {
    title: 'Harvest now, decrypt later',
    sub: 'Key exchange. Traffic recorded today can be read once a large quantum computer exists, so long-lived sensitive data goes first.',
    explain:
      'An attacker can record encrypted traffic now and keep it. If the key exchange is classical (X25519, P-256), a future quantum computer could recover the keys and read it. Hybrid key exchange adds ML-KEM so recorded traffic stays protected.',
  },
  auth: {
    title: 'Authentication',
    sub: 'Signatures and certificates. Forgery needs a quantum computer that exists at the time, but certificate and CA changes take years.',
    explain:
      'Servers prove who they are with signatures (RSA, ECDSA, Ed25519). A quantum attacker could forge them, but only once the computer exists, so this lane is about lead time rather than recorded data.',
  },
} as const

const TIER: Record<PlanItem['tier'], { label: string; tone: string }> = {
  first: { label: 'Act first', tone: 'text-exposure' },
  soon: { label: 'Act soon', tone: 'text-exposure' },
  plan: { label: 'Plan', tone: 'text-fg-2' },
  investigate: { label: 'Investigate', tone: 'text-review' },
  'needs-input': { label: 'Needs input', tone: 'text-review' },
}
const KIND: Record<Claim['kind'], string> = { fact: 'Fact', inference: 'Inference', recommendation: 'Recommendation', uncertainty: 'Uncertain' }
// A plan is fixed for a given scan and source, so each is fetched once, not on every visit to the tab.
// null means the server has none (no analyst report yet).
const plans = new Map<string, Plan | null>()

export function Migration({ scan, onOpen }: { scan: Scan | null; onOpen: (o: Observation) => void }) {
  const [source, setSource] = useState<PlanSource>('baseline')
  const key = scan ? `${scan.id}/${source}` : ''
  const [, rerender] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const live = useLiveRun()
  const asking = live?.status === 'running' && live.scanId === scan?.id
  const plan = plans.get(key)
  useEffect(() => {
    if (!scan || plans.has(key)) return
    setError(null)
    api.plan(scan.id, source).then((p) => {
      plans.set(key, p)
      rerender((n) => n + 1)
    }, () => setError("The plan couldn't be built for this survey."))
  }, [scan, source, key])

  const ask = async () => {
    if (!scan) return
    setError(null)
    try {
      const run = await startRun(scan.id)
      if (run.status === 'failed') return setError(`The analyst stopped: ${run.reason}`)
      plans.set(`${scan.id}/analyst`, await api.plan(scan.id, 'analyst'))
      rerender((n) => n + 1)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The analyst failed.')
    }
  }

  if (!scan) return <p className="surface px-6 py-16 text-center">Run a survey first. The plan is built from its results.</p>
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div role="tablist" aria-label="Report source" className="inline-flex rounded-[10px] border border-line bg-raised p-0.5">
          {(['baseline', 'analyst'] as const).map((s) => (
            <button
              key={s}
              role="tab"
              aria-selected={source === s}
              onClick={() => setSource(s)}
              className="rounded-lg px-3 py-1.5 text-[13px] text-fg-3 hover:text-fg aria-selected:bg-card aria-selected:text-fg aria-selected:shadow-sm"
            >
              {s === 'baseline' ? 'Baseline' : 'AI analyst'}
            </button>
          ))}
        </div>
        {plan && <Byline plan={plan} />}
      </div>
      {error && <p role="alert" className="rounded-xl border border-exposure/30 bg-exposure/5 px-4 py-3 text-fg">{error}</p>}
      {plan === undefined && !error && <p className="surface px-6 py-16 text-center">Building the plan…</p>}
      {plan === null && (
        <section className="surface grid place-items-center px-6 py-16 text-center">
          <div className="max-w-md">
            <h2 className="font-serif text-2xl font-normal">No analyst report for this survey yet</h2>
            <p className="mt-2">
              The analyst writes the same report with a language model, using your own Anthropic API key. Every sentence goes
              through the same checks as the baseline, and anything that fails is shown as rejected.
            </p>
            <button onClick={ask} disabled={asking || REPLAY} className="mt-6 rounded-[10px] bg-ink px-5 py-2 text-sm font-medium text-card disabled:opacity-60">
              {asking ? 'The analyst is writing…' : 'Ask the analyst (paid call)'}
            </button>
            {REPLAY && <p className="mt-3 text-[13px]">This is a recorded run. Run Fieldbook locally to ask the analyst.</p>}
            {asking && (
              <p className="mt-3 text-[13px]">
                Takes about a minute.{' '}
                <a href="#/activity" className="underline underline-offset-4 hover:text-fg">
                  Watch each step on Agent activity
                </a>
              </p>
            )}
          </div>
        </section>
      )}
      {plan && <Lanes plan={plan} scan={scan} onOpen={onOpen} />}
      <Comparison />
    </div>
  )
}

const pct = (n: number | null) => (n == null ? '–' : `${Math.round(n * 1000) / 10}%`)
let evalOnce: Promise<RecommendationEval | null> | undefined

/** The recommendation eval: both writers on the same hand-labelled scenarios. */
function Comparison() {
  const [ev, setEv] = useState<RecommendationEval | null>(null)
  useEffect(() => {
    evalOnce ??= api.recommendationEval().catch(() => null)
    evalOnce.then(setEv)
  }, [])
  if (!ev?.summary.analyst) return null
  const rows = [['Baseline (rules and templates)', ev.summary.baseline], [`AI analyst, ${ev.runs} runs each`, ev.summary.analyst]] as const
  const date = new Date(`${ev.date}T12:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
  return (
    <section className="surface overflow-hidden">
      <header className="border-b border-line px-6 py-4">
        <h2 className="font-serif text-xl font-normal">How the two writers compare</h2>
        <p className="mt-1 text-[13px]">
          Both wrote reports for the same {ev.scenarios} hand-labelled scenarios, including an unreachable service, missing standards and a
          certificate name that tries to give the model instructions.
        </p>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-left text-[14px]">
          <thead className="text-[13px] text-fg-3">
            <tr>
              <th className="px-6 py-2 font-normal">Writer</th>
              <th className="px-3 py-2 font-normal">Scenarios fully correct</th>
              <th className="px-3 py-2 font-normal">Rejected in first draft</th>
              <th className="px-3 py-2 font-normal">Held back when evidence was missing</th>
              <th className="px-6 py-2 font-normal">Citations that were real</th>
            </tr>
          </thead>
          <tbody className="figure tabular-nums">
            {rows.map(([name, s]) => (
              <tr key={name} className="border-t border-line">
                <th className="px-6 py-2.5 font-sans font-normal text-fg">{name}</th>
                <td className="px-3 py-2.5">{s.correct}</td>
                <td className="px-3 py-2.5">{pct(s.unsupported)}</td>
                <td className="px-3 py-2.5">{s.abstention}</td>
                <td className="px-6 py-2.5">{pct(s.citation_validity)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-line px-6 py-3 text-[13px] text-fg-3">
        Scored {date} with {ev.models.join(', ')}: {ev.calls} model calls
        {ev.cost_usd != null && <>, about ${ev.cost_usd.toFixed(2)} at list price</>}. Rejected sentences get one repair, so both
        writers' final reports are fully grounded. Method and caveats: <span className="figure">docs/evaluation.md</span>.
      </p>
    </section>
  )
}

function Byline({ plan }: { plan: Plan }) {
  const rejected = plan.claims.filter((c) => c.status === 'rejected').length
  const tokens = plan.usage?.reduce((n, u) => n + u.input_tokens + u.output_tokens, 0)
  return (
    <p className="text-[13px] text-fg-3">
      {plan.source === 'baseline' ? (
        <>Written by the <span className="text-fg">deterministic baseline</span> from rules and templates, no AI.</>
      ) : (
        <>
          Written by the <span className="text-fg">AI analyst</span> ({plan.usage?.[0]?.model}, {tokens?.toLocaleString()} tokens
          {plan.repaired ? `, ${plan.repaired} repaired once` : ''}).
        </>
      )}{' '}
      Every sentence was checked against the evidence: {plan.claims.length - rejected} accepted, {rejected} rejected.
    </p>
  )
}

function Lanes({ plan, scan, onOpen }: { plan: Plan; scan: Scan; onOpen: (o: Observation) => void }) {
  const byId = new Map(scan.observations.map((o) => [o.id, o]))
  return (
    <>
      <div className="grid gap-6 xl:grid-cols-2">
        {(['hndl', 'auth'] as const).map((lane) => (
          <section key={lane} className="surface overflow-hidden">
            <header className="border-b border-line px-6 py-4">
              <h2 className="inline-flex items-center gap-1.5">
                <span className="scribble inline-block text-base">{LANES[lane].title}</span>
                <Explain title={LANES[lane].title}>{LANES[lane].explain}</Explain>
              </h2>
              <p className="mt-2 text-[13px]">{LANES[lane].sub}</p>
            </header>
            <ol>
              {plan.items
                .filter((i) => i.lane === lane)
                .map((it) => (
                  <Entry key={it.service} item={it} claims={plan.claims.filter((c) => c.lane === lane && c.service === it.service)} byId={byId} passages={plan.passages} onOpen={onOpen} />
                ))}
            </ol>
          </section>
        ))}
      </div>
    </>
  )
}

function Entry({ item, claims, byId, passages, onOpen }: { item: PlanItem; claims: Claim[]; byId: Map<string, Observation>; passages: Record<string, Passage>; onOpen: (o: Observation) => void }) {
  const [why, setWhy] = useState(false)
  const t = TIER[item.tier]
  return (
    <li className="border-t border-line px-6 py-4 first:border-t-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 className="font-serif text-xl font-normal">{item.service}</h3>
        <span className={`font-hand text-[20px] leading-none ${t.tone}`}>{t.label}</span>
      </div>
      <ul className="mt-2 space-y-2">
        {claims.map((c) => (
          <li key={c.id} className="grid grid-cols-[92px_minmax(0,1fr)] gap-3 text-[14px] leading-[21px]">
            <span className="figure pt-px text-xs text-fg-3">{KIND[c.kind]}</span>
            <span className={c.status === 'rejected' ? 'text-fg-3 line-through' : 'text-fg'}>
              {c.text}
              {c.observation_ids.map((id, k) => {
                const o = byId.get(id)
                return o ? (
                  <button key={id} onClick={() => onOpen(o)} className="figure ml-1.5 text-xs text-fg-3 underline underline-offset-4 hover:text-fg" aria-label={`Evidence ${k + 1} for ${item.service}`}>
                    [{k + 1}]
                  </button>
                ) : null
              })}
              {c.citation_ids.map((id) => passages[id] && <Citation key={id} p={passages[id]} quotes={c.quoted_spans} />)}
              {c.status === 'rejected' && <span className="mt-1 block text-xs text-exposure no-underline">Rejected: {c.problems.join('; ')}</span>}
            </span>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1">
        <button onClick={() => setWhy((w) => !w)} aria-expanded={why} className="inline-flex items-center gap-1 text-[13px] text-fg-3 hover:text-fg">
          Why this priority?
          <ChevronDown aria-hidden size={14} className={`transition-transform ${why ? 'rotate-180' : ''}`} />
        </button>
        {item.lane === 'hndl' && item.service === 'payments-api' && (
          <a href="#/lab" className="text-[13px] text-fg-3 underline underline-offset-4 hover:text-fg">
            Run the lab experiment
          </a>
        )}
      </div>
      {why && (
        <div className="mt-2 rounded-xl border border-line bg-paper px-4 py-3 text-[13px]">
          <p>
            Rule <span className="figure text-fg">{item.rule}</span>: {item.reason}.
          </p>
          <dl className="mt-2 grid grid-cols-[120px_minmax(0,1fr)_auto] gap-x-3 gap-y-1">
            {item.inputs.map((i) => (
              <div key={i.name} className="contents">
                <dt>{i.name.replace('_', ' ')}</dt>
                <dd className={`figure ${i.source === 'missing' ? 'text-review' : 'text-fg'}`}>{i.value ?? 'needs input'}</dd>
                <dd className="text-xs text-fg-3">{i.source}{i.ref && !byId.has(i.ref) ? ` · ${i.ref}` : ''}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </li>
  )
}

/** A standards passage as a margin note: where it's from, the passage itself, and a link to the source. */
function Citation({ p, quotes }: { p: Passage; quotes: string[] }) {
  const [open, setOpen] = useState(false)
  const quote = quotes.find((q) => p.text.replace(/\s+/g, ' ').includes(q))
  return (
    <span className="mt-2 block border-l-2 border-line-strong pl-3 text-[13px] text-fg-2">
      <button onClick={() => setOpen((o) => !o)} aria-expanded={open} className="text-left hover:text-fg">
        {p.publisher} · {p.title.split(':')[0]} · {p.section.slice(0, 48)}
        {p.status === 'draft' && <span className="ml-2 rounded border border-review/40 px-1 text-xs text-review">draft</span>}
      </button>
      {quote && <q className="mt-1 block font-serif text-[15px] text-fg">{quote}</q>}
      {open && <span className="mt-1 block text-xs leading-5 text-fg-3">{p.text.slice(0, 700)}{p.text.length > 700 ? '…' : ''}</span>}
      <a href={p.url} target="_blank" rel="noreferrer" className="mt-1 inline-flex items-center gap-1 text-xs text-fg-3 underline underline-offset-4 hover:text-fg">
        Official source <ExternalLink aria-hidden size={12} />
      </a>
    </span>
  )
}
