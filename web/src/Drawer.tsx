import { X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api, type Evidence, type Observation, type Rule } from './api'
import { ClassBadge, fnLabel } from './ui'

type Props = { scanId: string; obs: Observation; rules: Rule[]; onClose: () => void }

/** Evidence drawer: the observation, the rule that classified it, and the raw probe output it came from. */
export function Drawer({ scanId, obs, rules, onClose }: Props) {
  const [ev, setEv] = useState<Evidence | null | 'loading' | 'error'>('loading')
  const close = useRef<HTMLButtonElement>(null)
  const rule = rules.find((r) => r.id === obs.rule)

  useEffect(() => {
    setEv('loading')
    if (obs.evidence_id === 'none') return setEv(null)
    api.evidence(scanId, obs.evidence_id).then(setEv, () => setEv('error'))
  }, [scanId, obs.evidence_id])

  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null
    close.current?.focus()
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      prev?.focus()
    }
  }, [onClose])

  const params = Object.entries(obs.params)
  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <div className="absolute inset-0 bg-ink/25" onClick={onClose} aria-hidden />
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="drawer-title"
        className="relative flex h-full w-full max-w-2xl animate-rise flex-col border-l border-line-strong bg-card shadow-[0_8px_32px_rgb(31_27_22/0.12)]"
      >
        <header className="flex items-start justify-between gap-4 border-b border-line px-6 py-5">
          <div className="min-w-0">
            <p className="text-[13px]">
              {obs.target} · {fnLabel(obs.function)}
            </p>
            <h2 id="drawer-title" className="figure mt-1 truncate text-xl">
              {obs.algorithm ?? (obs.status === 'unsupported' ? 'Unsupported' : 'Unknown')}
            </h2>
            <div className="mt-2">
              <ClassBadge cls={obs.classification} />
            </div>
          </div>
          <button ref={close} onClick={onClose} aria-label="Close evidence" className="rounded-lg p-1.5 text-fg-3 hover:bg-raised-2 hover:text-fg">
            <X size={18} />
          </button>
        </header>

        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {obs.note && <p className="rounded-xl border border-review/30 bg-review/5 px-4 py-3 text-[13px] text-fg">{obs.note}</p>}

          <Section title="Why this classification">
            <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2 text-[13px]">
              <dt>Rule</dt>
              <dd className="figure text-fg">{obs.rule}</dd>
              {rule && (
                <>
                  <dt>Source</dt>
                  <dd className="text-fg">{rule.source}</dd>
                  {rule.note && (
                    <>
                      <dt>Meaning</dt>
                      <dd className="text-fg">{rule.note}</dd>
                    </>
                  )}
                </>
              )}
              <dt>Status</dt>
              <dd className="text-fg">{obs.status} (from a {obs.protocol.toUpperCase()} handshake)</dd>
            </dl>
          </Section>

          {params.length > 0 && (
            <Section title="Observed details">
              <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2 text-[13px]">
                {params.map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt>{k.replaceAll('_', ' ')}</dt>
                    <dd className="figure break-words text-fg">{show(v)}</dd>
                  </div>
                ))}
              </dl>
            </Section>
          )}

          <Section title="Evidence">
            {ev === 'loading' && <p className="text-[13px]">Loading probe output…</p>}
            {ev === 'error' && <p className="text-[13px] text-exposure">Could not load the evidence record.</p>}
            {ev === null && <p className="text-[13px]">No probe ran: the target was refused before any connection. The reason above is the evidence.</p>}
            {typeof ev === 'object' && ev && <EvidenceView ev={ev} needle={obs.algorithm} />}
          </Section>
        </div>
      </aside>
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="mb-3 text-[13px] font-medium text-fg">{title}</h3>
      {children}
    </section>
  )
}

function EvidenceView({ ev, needle }: { ev: Evidence; needle: string | null }) {
  const lines = ev.output.split('\n')
  return (
    <>
      <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2 text-[13px]">
        <dt>Probe</dt>
        <dd className="figure text-fg">{ev.probe}</dd>
        <dt>Command</dt>
        <dd className="figure break-all text-fg">{ev.command.join(' ')}</dd>
        <dt>Captured</dt>
        <dd className="figure text-fg">
          {new Date(ev.started_at).toLocaleString()} · {ev.duration_ms} ms · exit {ev.exit_code ?? '—'}
        </dd>
        <dt>SHA-256</dt>
        <dd className="figure break-all text-fg">{ev.sha256}</dd>
        {ev.error && (
          <>
            <dt>Error</dt>
            <dd className="text-review">{ev.error}</dd>
          </>
        )}
      </dl>
      <pre className="figure mt-4 max-h-[28rem] overflow-auto rounded-xl border border-line bg-paper p-4 text-xs leading-5 text-fg-2">
        {lines.map((l, i) => {
          const hit = needle && l.includes(needle)
          return (
            <span key={i} className={hit ? '-mx-4 block bg-quantum/10 px-4 text-quantum' : 'block'}>
              {l || ' '}
            </span>
          )
        })}
      </pre>
      <p className="mt-2 text-xs text-fg-3">Highlighted lines contain the observed value. Output is stored exactly as the probe printed it.</p>
    </>
  )
}

/** A parameter as text. A certificate chain entry reads "CA (key), issued by its parent". */
function show(v: unknown): string {
  if (!Array.isArray(v)) return String(v)
  if (!v.length) return '—'
  return v
    .map((x) => (x && typeof x === 'object' && 'subject_cn' in x ? `${x.subject_cn} (${x.key_algorithm}), issued by ${x.issuer_cn}` : String(x)))
    .join('; ')
}
