import { ChevronDown, ExternalLink } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, type Claim, type Observation, type Passage, type Plan, type PlanItem, type Scan } from './api'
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
// A plan is fixed for a given scan, so it is fetched once per scan, not on every visit to the tab.
const plans = new Map<string, Plan>()

export function Migration({ scan, onOpen }: { scan: Scan | null; onOpen: (o: Observation) => void }) {
  const id = scan?.id
  const [plan, setPlan] = useState<Plan | null>(() => (id && plans.get(id)) || null)
  const [error, setError] = useState(false)
  useEffect(() => {
    if (!id || plans.has(id)) return
    setError(false)
    api.plan(id).then((p) => {
      if (p) plans.set(id, p)
      setPlan(p)
    }, () => setError(true))
  }, [id])

  if (!scan) return <p className="surface px-6 py-16 text-center">Run a survey first. The plan is built from its results.</p>
  if (error) return <p role="alert" className="surface px-6 py-16 text-center">The plan couldn't be built for this survey.</p>
  if (!plan) return <p className="surface px-6 py-16 text-center">Building the plan…</p>

  const byId = new Map(scan.observations.map((o) => [o.id, o]))
  const rejected = plan.claims.filter((c) => c.status === 'rejected').length
  return (
    <div className="space-y-6">
      <p className="text-[13px] text-fg-3">
        Written by the <span className="text-fg">deterministic baseline</span> from rules and templates, no AI. Every sentence
        was checked against the evidence: {plan.claims.length - rejected} accepted, {rejected} rejected.
      </p>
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
    </div>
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
      <button onClick={() => setWhy((w) => !w)} aria-expanded={why} className="mt-3 inline-flex items-center gap-1 text-[13px] text-fg-3 hover:text-fg">
        Why this priority?
        <ChevronDown aria-hidden size={14} className={`transition-transform ${why ? 'rotate-180' : ''}`} />
      </button>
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
