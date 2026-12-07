import { Check, CircleAlert, LoaderCircle, X } from 'lucide-react'
import type { Cls, ScanEvent } from './api'
import { CLASS } from './ui'

type TargetState = { state: 'queued' | 'done' | 'refused'; probes?: number; classes?: Partial<Record<Cls, number>>; error?: string | null }
export type Live = { scanId: string; startedAt: number; order: string[]; targets: Record<string, TargetState>; done: boolean; failed?: string }

export const startLive = (scanId: string): Live => ({ scanId, startedAt: Date.now(), order: [], targets: {}, done: false })

/** Fold one server event into the live view. Events can repeat on reconnect, so this is idempotent. */
export function apply(live: Live, e: ScanEvent): Live {
  const t = e.target
  switch (e.kind) {
    case 'target_queued':
      if (!t || live.order.includes(t)) return live
      return { ...live, order: [...live.order, t], targets: { ...live.targets, [t]: { state: 'queued' } } }
    case 'target_done': {
      if (!t) return live
      const d = e.data as { error: string | null; probes: number; classes: Partial<Record<Cls, number>> }
      const state = d.error && d.probes === 0 ? 'refused' : 'done'
      return { ...live, targets: { ...live.targets, [t]: { state, probes: d.probes, classes: d.classes, error: d.error } } }
    }
    case 'scan_saved':
      return { ...live, done: true }
    case 'scan_failed':
      return { ...live, done: true, failed: String(e.data.reason ?? 'scan failed') }
    default:
      return live
  }
}

export function LiveScan({ live }: { live: Live }) {
  const finished = live.order.filter((t) => live.targets[t].state !== 'queued').length
  return (
    <section aria-live="polite" className="surface animate-rise p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-base">
          {live.failed ? 'Scan failed' : live.done ? 'Scan complete' : 'Scanning allowlisted services'}
        </h2>
        <p className="figure text-[13px] text-fg-3">
          {finished}/{live.order.length || '…'} services · {live.scanId}
        </p>
      </div>
      {live.failed && <p className="mt-2 text-exposure">{live.failed}</p>}
      <ul className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {live.order.map((name) => {
          const s = live.targets[name]
          return (
            <li key={name} className="flex items-center gap-3 rounded-xl border border-line bg-raised px-3 py-2.5">
              {s.state === 'queued' ? (
                <LoaderCircle aria-label="Probing" size={16} className="shrink-0 animate-spin text-fg-3" />
              ) : s.state === 'refused' ? (
                <X aria-label="Not reachable" size={16} className="shrink-0 text-review" />
              ) : Object.keys(s.classes ?? {}).every((c) => c === 'unknown' || c === 'unsupported') ? (
                <CircleAlert aria-label="Probed, but not assessable" size={16} className="shrink-0 text-review" />
              ) : (
                <Check aria-label="Done" size={16} className="shrink-0 text-quantum" />
              )}
              <span className="min-w-0">
                <span className="block truncate text-[13px] text-fg">{name}</span>
                <span className="mt-1 flex gap-1" aria-hidden>
                  {Object.entries(s.classes ?? {}).flatMap(([cls, n]) =>
                    Array.from({ length: n ?? 0 }, (_, i) => (
                      <span key={cls + i} className={`size-1.5 rounded-full ${CLASS[cls as Cls].dot}`} />
                    )),
                  )}
                  {s.state === 'queued' && <span className="text-xs text-fg-3">handshaking…</span>}
                </span>
              </span>
              {s.probes !== undefined && <span className="figure ml-auto text-xs text-fg-3">{s.probes} {s.probes === 1 ? 'probe' : 'probes'}</span>}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
