import { ArrowUpRight, Clock, Globe, Server } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import type { Observation, Scan, ScanSummary } from './api'
import { MATRIX, rows, stats } from './derive'
import type { Live } from './LiveScan'
import { LiveScan } from './LiveScan'
import { Cores, Dial } from './Sketch'
import { CLASS, ClassBadge, Explain, FUNCTIONS, ago, duration } from './ui'

type Props = {
  scan: Scan | null
  history: ScanSummary[]
  live: Live | null
  onOpen: (o: Observation) => void
  onRun: () => void
  running: boolean
}

export function Overview({ scan, history, live, onOpen, onRun, running }: Props) {
  return (
    <div className="space-y-6">
      {live && <LiveScan live={live} />}
      {!scan ? <Empty onRun={onRun} running={running} /> : <Posture scan={scan} onOpen={onOpen} />}
      {history.length > 0 && <History history={history} />}
    </div>
  )
}

function Empty({ onRun, running }: { onRun: () => void; running: boolean }) {
  return (
    <section className="surface grid place-items-center px-6 py-20 text-center">
      <div className="max-w-md">
        <h2 className="font-serif text-2xl font-normal">Nothing surveyed yet</h2>
        <p className="mt-2">
          A scan performs real TLS and SSH handshakes against the allowlisted lab services and records what each one
          negotiated. Nothing outside the allowlist is ever contacted.
        </p>
        <button
          onClick={onRun}
          disabled={running}
          className="mt-6 rounded-[10px] bg-ink px-5 py-2 text-sm font-medium text-card disabled:opacity-60"
        >
          Run first survey
        </button>
      </div>
    </section>
  )
}

function Posture({ scan, onOpen }: { scan: Scan; onOpen: (o: Observation) => void }) {
  const s = stats(scan)
  const n = s.reachable.length
  const [replay, setReplay] = useState(0)
  const headline =
    n === 0
      ? 'No service could be assessed in this survey'
      : `${s.classicalAuth.length} of ${n} services still sign with classical keys`
  return (
    <>
      <section className="ruled -mx-4 grid gap-10 rounded-2xl px-4 pt-10 pb-8 sm:-mx-8 sm:pr-8 sm:pl-16 lg:grid-cols-[1.1fr_1fr] lg:items-end">
        <div>
          <p className="figure text-xs text-fg-3">
            Survey {scan.id.replace('scan-', '')} · {ago(scan.started_at)}
          </p>
          <h1 className="mt-3 max-w-[16ch] font-serif text-[40px] leading-[1.05] font-normal tracking-[-0.02em] sm:text-5xl">{headline}</h1>
          <p className="mt-4 max-w-[34rem] text-[17px] leading-[27px]">
            In the age of AI the attack surface is redrawn every week. Fieldbook sketches your cryptography from real TLS and
            SSH handshakes, function by function, so you can keep production safe and the surface small as the landscape
            keeps moving.
          </p>
        </div>
        <dl aria-label="Summary" className="grid grid-cols-2 border-t border-line-strong sm:grid-cols-4">
          <Reading tone="text-quantum" value={s.hybridKex.length} of={n} label="hybrid key exchange" />
          <Reading tone="text-exposure" value={s.classicalKex.length} of={n} label="classical key exchange, open to harvest-now-decrypt-later" />
          <Reading tone="text-exposure" value={s.classicalAuth.length} of={n} label="classical authentication" />
          <Reading tone="text-review" value={s.notAssessed.length} of={s.all.length} label="not assessed, never counted as a pass" />
        </dl>
      </section>

      <Sheet
        title="Core samples"
        sub="Each service is drilled with real handshakes. Its layers come up as a core: key exchange on top, bulk cipher at the bottom. Select a layer for its evidence."
        action={<button onClick={() => setReplay((r) => r + 1)} className="text-[13px] text-fg-3 underline underline-offset-4 hover:text-fg">Drill again</button>}
      >
        <div className="graph overflow-x-auto">
          <div className="min-w-[900px]">
            <Cores key={`c${replay}${scan.id}`} scan={scan} onOpen={onOpen} />
          </div>
        </div>
      </Sheet>

      {s.hybridButClassicalAuth.length > 0 && (
        <aside className="relative mx-auto max-w-2xl -rotate-[0.6deg] rounded-sm border border-[#e9dca0] bg-[#fdf5c9] px-6 pt-6 pb-5 text-fg shadow-[0_6px_18px_rgb(31_27_22/0.08)]">
          <span aria-hidden className="absolute -top-3 left-1/2 h-6 w-28 -translate-x-1/2 rotate-2 bg-[#efe9df]/80 shadow-sm" />
          <p className="font-hand text-[22px] leading-7">
            Note to self: {s.hybridButClassicalAuth.length} of {s.hybridKex.length} services with hybrid key exchange still
            prove who they are with classical signatures ({s.hybridButClassicalAuth.map((r) => r.target.name).join(', ')}).
            Recorded traffic is protected. Their identity is not post-quantum yet.
          </p>
        </aside>
      )}

      <Sheet
        title="The dial"
        sub="The same survey, read the other way: one ring per function, one sector per service. The rings turn into line as each service is read."
        action={<button onClick={() => setReplay((r) => r + 1)} className="text-[13px] text-fg-3 underline underline-offset-4 hover:text-fg">Turn again</button>}
      >
        <Dial key={`d${replay}${scan.id}`} scan={scan} onOpen={onOpen} />
      </Sheet>

      <Matrix scan={scan} onOpen={onOpen} />
    </>
  )
}

function Reading({ tone, value, of, label }: { tone: string; value: number; of: number; label: string }) {
  return (
    <div className="border-line pt-4 pr-4 [&:nth-child(n+2)]:pl-4 sm:[&:nth-child(n+2)]:border-l">
      <dd className="flex items-baseline gap-1.5">
        <span className={`figure text-[32px] leading-none font-medium ${tone}`}>{value}</span>
        <span className="figure text-[13px] text-fg-3">/ {of}</span>
      </dd>
      <dt className="mt-2 text-[13px] leading-[18px]">{label}</dt>
    </div>
  )
}

function Sheet({ title, sub, action, children }: { title: string; sub: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="surface overflow-hidden">
      <header className="flex flex-wrap items-end justify-between gap-3 border-b border-line px-6 py-4">
        <div>
          <h2 className="scribble inline-block text-base">{title}</h2>
          <p className="mt-2 max-w-3xl text-[13px]">{sub}</p>
        </div>
        {action}
      </header>
      {children}
    </section>
  )
}

function Matrix({ scan, onOpen }: { scan: Scan; onOpen: (o: Observation) => void }) {
  return (
    <section className="surface overflow-hidden">
      <header className="flex flex-wrap items-end justify-between gap-3 border-b border-line px-5 py-4">
        <div>
          <h2 className="scribble inline-block text-base">Field log</h2>
          <p className="mt-1 text-[13px]">
            Each cryptographic function is assessed on its own. Select any cell to see the handshake evidence behind it.
          </p>
        </div>
        <Legend />
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[980px] table-fixed border-collapse text-left">
          <thead>
            <tr className="bg-raised text-xs text-fg-3">
              <th scope="col" className="w-[190px] px-5 py-3 font-normal">Service</th>
              {MATRIX.map((f) => (
                <th key={f} scope="col" className="px-3 py-3 font-normal">
                  <span className="inline-flex items-center gap-1">
                    {FUNCTIONS[f].label}
                    <Explain title={FUNCTIONS[f].label}>{FUNCTIONS[f].explain}</Explain>
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows(scan).map(({ target, cells, kex }) => (
              <tr key={target.name} className="border-t border-line">
                <th scope="row" className="px-5 py-3 text-left align-top font-normal">
                  <span className="flex items-center gap-2 font-medium whitespace-nowrap text-fg">
                    {target.zone === 'public' ? (
                      <Globe aria-label="Public" size={14} className="text-fg-3" />
                    ) : (
                      <Server aria-label="Internal" size={14} className="text-fg-3" />
                    )}
                    {target.name}
                  </span>
                  <span className="figure mt-0.5 block text-xs whitespace-nowrap text-fg-3">
                    {target.protocol}:{target.port} · {target.zone}
                  </span>
                </th>
                {kex && kex.status !== 'observed' ? (
                  // Nothing was assessed: say why once, instead of repeating it in every cell.
                  <td colSpan={MATRIX.length} className="px-1.5 py-1.5 align-top">
                    <button
                      onClick={() => onOpen(kex)}
                      className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 rounded-lg px-3 py-2.5 text-left hover:bg-raised-2"
                    >
                      <ClassBadge cls={kex.classification} compact />
                      <span className="text-[13px] text-fg-2">{kex.note}</span>
                      <span className="text-xs text-fg-3">No function could be assessed. This is not a pass.</span>
                    </button>
                  </td>
                ) : (
                  MATRIX.map((f) => (
                    <td key={f} className="px-1.5 py-1.5 align-top">
                      <Cell value={cells[f]} onOpen={onOpen} />
                    </td>
                  ))
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <footer className="border-t border-line px-5 py-3 text-xs text-fg-3">
        Scan <span className="figure">{scan.id}</span> · {ago(scan.started_at)} · {duration(scan.started_at, scan.finished_at)} ·{' '}
        {scan.tools.openssl}
      </footer>
    </section>
  )
}

function Cell({ value, onOpen }: { value: Observation | 'n/a' | undefined; onOpen: (o: Observation) => void }) {
  if (value === 'n/a') return <span className="block px-3 py-2.5 text-xs text-fg-3/60">not applicable</span>
  if (!value) return <span className="block px-3 py-2.5 text-xs text-fg-3">not observed</span>
  const c = CLASS[value.classification]
  return (
    <button
      onClick={() => onOpen(value)}
      className={`group block w-full rounded-lg px-3 py-2 text-left transition-colors hover:bg-raised-2`}
      aria-label={`${value.target} ${FUNCTIONS[value.function].label}: ${value.algorithm ?? value.status}, ${c.label}. Show evidence.`}
    >
      <span className="figure block truncate text-[13px] text-fg" title={value.algorithm ?? undefined}>{value.algorithm ?? "—"}</span>
      <span className="mt-0.5 flex items-center justify-between gap-2">
        <ClassBadge cls={value.classification} compact />
        <ArrowUpRight aria-hidden size={13} className="text-fg-3 opacity-0 transition-opacity group-hover:opacity-100" />
      </span>
      {value.status !== 'observed' && value.note && <span className="mt-1 block text-xs leading-4 text-fg-3">{value.note}</span>}
    </button>
  )
}

function Legend() {
  const shown = ['hybrid-pq', 'quantum-vulnerable', 'symmetric-review', 'unknown'] as const
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1">
      {shown.map((k) => (
        <li key={k}>
          <ClassBadge cls={k} compact />
        </li>
      ))}
    </ul>
  )
}

function History({ history }: { history: ScanSummary[] }) {
  return (
    <section className="surface">
      <h2 className="border-b border-line px-5 py-4 text-base"><span className="scribble inline-block">Earlier surveys</span></h2>
      <ul>
        {history.slice(0, 6).map((h) => (
          <li key={h.id} className="flex flex-wrap items-center gap-x-6 gap-y-1 border-t border-line px-5 py-3 text-[13px] first:border-t-0">
            <span className="figure text-fg">{h.id}</span>
            <span className={h.status === 'complete' ? 'text-fg-2' : 'text-review'}>{h.status}</span>
            <span className="figure">{h.targets} targets · {h.probes} probes</span>
            <span className="ml-auto inline-flex items-center gap-1.5 text-fg-3">
              <Clock aria-hidden size={12} /> {ago(h.started_at)}
            </span>
          </li>
        ))}
      </ul>
    </section>
  )
}
