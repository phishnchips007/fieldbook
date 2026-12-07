import { CircleAlert, CircleCheck, FlaskConical, Gauge, LoaderCircle, RotateCcw, ScanSearch, ShieldCheck, Undo2, type LucideIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, REPLAY, type Comparison, type GridRow, type LabChange, type LabState, type LabStep } from './api'
import { Explain } from './ui'

const HYBRID = 'X25519MLKEM768'
const STEP: Record<string, { icon: LucideIcon; say: (s: LabStep) => string }> = {
  measured_before: { icon: Gauge, say: (s) => `Tried ${s.clients} clients against the original config` },
  applied: { icon: FlaskConical, say: (s) => `payments-api checked the new line with nginx -t and reloaded: ${s.line}` },
  rescanned: { icon: ScanSearch, say: (s) => `Rescanned payments-api with the survey's own scanner: it negotiated ${s.group ?? 'nothing'}` },
  verified: { icon: ShieldCheck, say: (s) => `Verified: the server now negotiates ${s.group}` },
  benchmarked: {
    icon: Gauge,
    say: (s) => `Timed 500 handshakes of each, alternating in ${s.rounds} rounds: hybrid was slower in ${s.slower} of ${s.rounds}`,
  },
  measured_after: { icon: Gauge, say: (s) => `Tried the same ${s.clients} clients against the new config` },
  rolled_back: { icon: Undo2, say: (s) => `Rolled back on its own: ${s.reason}` },
  restored: { icon: Undo2, say: (s) => `payments-api checked the original line and reloaded: ${s.line}` },
}
const ms = (n: number) => `${n.toFixed(2)} ms`
const when = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

export function Lab() {
  const [state, setState] = useState<LabState | null>(null)
  const [steps, setSteps] = useState<LabStep[]>([])
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const change = state?.change ?? null

  const load = () => api.lab().then(setState, () => setError("Couldn't reach the lab."))
  useEffect(() => {
    load()
  }, [])
  // A change already running (started in another tab, or before a reload) is followed too.
  const running = change?.state === 'running'
  useEffect(() => {
    if (!running || !change) return
    setSteps([])
    return api.followLab(change.id, change.rollback ? 'rollback' : 'apply', (s) => setSteps((all) => [...all, s]), (reason) => {
      if (reason) setError(reason)
      load()
    })
  }, [running, change?.id, change?.rollback])

  // Replay build: play the recorded change back, then its rollback if there was one.
  const [playing, setPlaying] = useState(false)
  useEffect(() => {
    if (!playing || !change) return
    setSteps([])
    const push = (s: LabStep) => setSteps((all) => [...all, s])
    let stop = api.followLab(change.id, 'apply', push, () => {
      stop = change.rollback ? api.followLab(change.id, 'rollback', push, () => setPlaying(false)) : (setPlaying(false), () => {})
    })
    return () => stop()
  }, [playing, change])

  const act = async (f: () => Promise<unknown>) => {
    setError(null)
    setBusy(true)
    try {
      await f()
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The lab could not do that.')
    } finally {
      setBusy(false)
    }
  }

  if (!state) return <p className="surface px-6 py-16 text-center">{error ?? 'Reading the lab…'}</p>
  const profile = state.status?.profile
  const canPropose = state.enabled && profile === 'classical' && change?.state !== 'proposed' && !running
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <p className="text-[14px]">
          <span className="text-fg">payments-api</span> is running{' '}
          <span className={`figure ${profile === 'hybrid' ? 'text-quantum' : 'text-exposure'}`}>{state.status?.line ?? 'an unknown config'}</span>
        </p>
        <Explain title="What this lab does">
          It makes one real change to one lab server, with your approval, and then checks it instead of trusting it. The only thing it
          can write is payments-api's key-exchange line, and only one of two fixed versions. payments-api checks the file with nginx -t
          before reloading, and keeps the last good one if the check fails. Every number here was measured on this machine, over the
          lab's Docker network.
        </Explain>
      </div>

      {!state.enabled && (
        <p className="rounded-xl border border-review/30 bg-review/5 px-4 py-3 text-[14px] text-fg">
          {REPLAY ? (
            <>This is a recorded run, so the lab is read-only. The name typed into the approval box is shown as “the project owner”.</>
          ) : (
            <>
              Lab changes are off, so this page is read-only. To try it, restart with{' '}
              <code className="figure">FIELDBOOK_LAB_CHANGES_ENABLED=true make up</code>.
            </>
          )}
        </p>
      )}
      {error && <p role="alert" className="rounded-xl border border-exposure/30 bg-exposure/5 px-4 py-3 text-fg">{error}</p>}

      {(canPropose || change?.state === 'proposed') && (
        <Proposal
          change={change?.state === 'proposed' ? change : null}
          name={name}
          setName={setName}
          busy={busy}
          onPropose={() => act(api.propose)}
          onApprove={(c) => act(() => api.approve(c.id, name))}
        />
      )}

      {REPLAY && change && (
        <button onClick={() => setPlaying(true)} disabled={playing} className="rounded-[10px] bg-ink px-5 py-2 text-sm font-medium text-card disabled:opacity-60">
          {playing ? 'Replaying the change…' : 'Replay the change'}
        </button>
      )}
      {(running || playing) && <Steps steps={steps} />}
      {change && change.state !== 'proposed' && !running && !playing && (
        <Result change={change} enabled={state.enabled} name={name} setName={setName} busy={busy} onRollback={() => act(() => api.rollback(change.id, name))} />
      )}
    </div>
  )
}

function Proposal({ change, name, setName, busy, onPropose, onApprove }: {
  change: LabChange | null
  name: string
  setName: (s: string) => void
  busy: boolean
  onPropose: () => void
  onApprove: (c: LabChange) => void
}) {
  return (
    <section className="surface px-6 py-5">
      <h2 className="font-serif text-2xl font-normal">Switch payments-api to hybrid key exchange</h2>
      <p className="mt-1 max-w-2xl text-[14px]">
        The plan ranks payments-api's key exchange first: it is public and carries data that has to stay secret for years. Adding the
        hybrid group protects new connections against recording now and decrypting later. Nothing changes until a person approves it.
      </p>
      <Lines from="ssl_ecdh_curve X25519:prime256v1;" to="ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" />
      {!change ? (
        <button onClick={onPropose} disabled={busy} className="mt-5 rounded-[10px] bg-ink px-5 py-2 text-sm font-medium text-card disabled:opacity-60">
          Propose this change
        </button>
      ) : (
        <form
          className="mt-5 flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            onApprove(change)
          }}
        >
          <label className="grid gap-1 text-[13px]">
            Approved by
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              required
              placeholder="Your name"
              className="w-64 rounded-lg border border-line bg-card px-3 py-1.5 text-[14px] text-fg"
            />
          </label>
          <button disabled={busy || !name.trim()} className="rounded-[10px] bg-ink px-5 py-2 text-sm font-medium text-card disabled:opacity-60">
            Approve and apply
          </button>
          <p className="basis-full text-xs text-fg-3">
            Proposed {when(change.proposed_at)}. Your name and the time are recorded with the change. It takes about a minute: 1,000 measured
            handshakes, a reload and a rescan.
          </p>
        </form>
      )}
    </section>
  )
}

function Lines({ from, to, observed }: { from: string; to: string; observed?: string | null }) {
  const cells = [
    ['Original', from, 'text-fg-2'],
    ['Proposed', to, 'text-fg'],
    ...(observed !== undefined ? [['Observed after', observed ? `negotiated ${observed}` : 'not observed', observed === HYBRID ? 'text-quantum' : 'text-exposure']] : []),
  ]
  return (
    <dl className={`mt-4 grid gap-3 ${cells.length === 3 ? 'md:grid-cols-3' : 'md:grid-cols-2'}`}>
      {cells.map(([k, v, tone]) => (
        <div key={k} className="rounded-xl border border-line bg-paper px-4 py-3">
          <dt className="text-xs text-fg-3">{k}</dt>
          <dd className={`figure mt-1 break-words text-[13px] ${tone}`}>{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function Steps({ steps }: { steps: LabStep[] }) {
  return (
    <section aria-live="polite" className="surface overflow-hidden">
      <ol>
        {steps.map((s, k) => {
          const { icon: Icon, say } = STEP[s.step] ?? { icon: CircleCheck, say: () => s.step }
          return (
            <li key={k} className="grid grid-cols-[24px_minmax(0,1fr)_auto] gap-3 border-t border-line px-6 py-3 text-[14px] first:border-t-0">
              <Icon aria-hidden size={18} className="mt-0.5 text-fg-2" />
              <span className="text-fg">{say(s)}</span>
              <span className="figure text-xs text-fg-3">{new Date(s.at).toLocaleTimeString()}</span>
            </li>
          )
        })}
        <li className="flex items-center gap-3 border-t border-line px-6 py-3 text-[14px] text-fg-3 first:border-t-0">
          <LoaderCircle aria-hidden size={16} className="animate-spin" />
          {steps.length ? 'Working on the next step…' : 'Starting…'}
        </li>
      </ol>
    </section>
  )
}

function Result({ change, enabled, name, setName, busy, onRollback }: {
  change: LabChange
  enabled: boolean
  name: string
  setName: (s: string) => void
  busy: boolean
  onRollback: () => void
}) {
  const kex = change.rescan?.find((o) => o.function === 'key_exchange')?.algorithm ?? null
  const before = change.before?.grid.find((r) => r.client.startsWith('OpenSSL 3.5'))?.group ?? null
  return (
    <>
      <section className="surface px-6 py-5">
        <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
          <h2 className="font-serif text-2xl font-normal">
            {change.state === 'failed' ? 'The change did not verify' : (
              <>
                <span className="figure text-exposure">{before ?? 'X25519'}</span> <span className="text-fg-3">→</span>{' '}
                <span className="figure text-quantum">{kex}</span>
              </>
            )}
          </h2>
          <p className="text-[13px] text-fg-3">
            {change.approved && <>Approved by {change.approved.by}, {when(change.approved.at)}</>}
            {change.state === 'rolled-back' && change.rollback && <> · rolled back by {change.rollback.by}, {when(change.rollback.at)}</>}
          </p>
        </div>
        {change.state === 'failed' && <p className="mt-2 text-[14px] text-exposure">{change.error}</p>}
        {change.state === 'rolled-back' && (
          <p className="mt-2 text-[14px]">
            <RotateCcw aria-hidden size={15} className="mr-2 inline align-[-2px] text-fg-3" />
            Rolled back. The rescan afterwards negotiated <span className="figure text-fg">{change.rollback_group}</span>, so payments-api is classical
            again. The measurements below are from when the change was applied.
          </p>
        )}
        <Lines from={change.lines.from} to={change.lines.to} observed={kex} />
      </section>

      {change.benchmark && <Latency bench={change.benchmark} />}
      {change.before && change.after && <Grid before={change.before.grid} after={change.after.grid} />}

      {change.gaps && (
        <section className="surface px-6 py-5">
          <h2 className="font-serif text-xl font-normal">Still classical</h2>
          <ul className="mt-2 space-y-1.5 text-[14px]">
            {change.gaps.map((g) => (
              <li key={g} className="flex gap-2 text-fg">
                <CircleAlert aria-hidden size={16} className="mt-0.5 shrink-0 text-exposure" />
                {g}
              </li>
            ))}
          </ul>
          <p className="mt-4 border-t border-line pt-3 text-[14px]">
            Key exchange is hybrid now, but the server still proves its identity with classical signatures. Next step: signature
            migration, not yet supported by most clients.
          </p>
        </section>
      )}

      {change.state === 'applied' && enabled && (
        <form
          className="surface flex flex-wrap items-end gap-3 px-6 py-5"
          onSubmit={(e) => {
            e.preventDefault()
            onRollback()
          }}
        >
          <label className="grid gap-1 text-[13px]">
            Rolled back by
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required placeholder="Your name"
              className="w-64 rounded-lg border border-line bg-card px-3 py-1.5 text-[14px] text-fg" />
          </label>
          <button disabled={busy || !name.trim()} className="inline-flex items-center gap-2 rounded-[10px] border border-line-strong bg-card px-4 py-2 text-sm font-medium text-fg disabled:opacity-60">
            <Undo2 aria-hidden size={15} />
            Roll back to classical
          </button>
          <p className="basis-full text-xs text-fg-3">Puts the original line back and rescans to check the server negotiates classically again.</p>
        </form>
      )}
    </>
  )
}

/** Classical above the line, hybrid below, on one axis, so the shift reads at a glance. */
function Latency({ bench }: { bench: Comparison }) {
  const { classical: before, hybrid: after, rounds } = bench
  const all = [...before.samples_ms, ...after.samples_ms].sort((a, b) => a - b)
  const lo = all[0]
  const hi = all[Math.floor(all.length * 0.99)] // the slowest 1% would squash the rest into a few bars
  const BINS = 40
  const w = (hi - lo) / BINS
  const count = (xs: number[]) => {
    const c = Array.from({ length: BINS }, () => 0)
    for (const x of xs) if (x <= hi) c[Math.min(BINS - 1, Math.floor((x - lo) / w))]++
    return c
  }
  const [b, a] = [count(before.samples_ms), count(after.samples_ms)]
  const peak = Math.max(...b, ...a)
  const W = 720, H = 84
  const X = (v: number) => ((v - lo) / (hi - lo)) * W
  const diff = after.median_ms - before.median_ms
  const slower = rounds.filter((r) => r.hybrid > r.classical).length
  const consistent = slower === rounds.length || slower === 0
  const ticks = [lo, lo + (hi - lo) / 2, hi]
  return (
    <section className="surface overflow-hidden">
      <header className="border-b border-line px-6 py-4">
        <h2 className="font-serif text-xl font-normal">Handshake time</h2>
        <p className="mt-1 max-w-3xl text-[13px]">
          {consistent ? (
            <>
              In this run hybrid was {diff >= 0 ? 'slower' : 'faster'} in all {rounds.length} rounds:{' '}
              <span className="figure text-fg">
                {Math.abs(diff).toFixed(2)} ms ({diff >= 0 ? '+' : '−'}
                {Math.abs((diff / before.median_ms) * 100).toFixed(0)}%)
              </span>{' '}
              at the median.
            </>
          ) : (
            <>
              No consistent difference: hybrid was slower in {slower} of {rounds.length} rounds, and{' '}
              <span className="figure text-fg">{Math.abs(diff).toFixed(2)} ms</span> apart at the median.
            </>
          )}{' '}
          On one laptop, repeated runs have landed on both sides of zero, so treat a fraction of a millisecond here as noise; the
          handshake bytes below are the cost that repeats. 500 full handshakes of each with Python's ssl on OpenSSL 3.5, no session
          reuse, alternating {bench.per_round} classical and {bench.per_round} hybrid per round so drift falls on both alike.
        </p>
      </header>
      <div className="px-6 py-4">
        <p className="text-xs text-fg-3">Classical</p>
        {/* Bars only: labels stay HTML so they keep their size when the drawing scales down. */}
        <svg viewBox={`0 0 ${W} ${H * 2 + 1}`} preserveAspectRatio="none" className="my-1 h-[168px] w-full" role="img"
          aria-label={`Handshake time distribution: classical median ${ms(before.median_ms)}, hybrid median ${ms(after.median_ms)}`}>
          {b.map((n, i) => n > 0 && <rect key={`b${i}`} x={(i * W) / BINS + 1} width={W / BINS - 2} y={H - (n / peak) * H} height={(n / peak) * H} fill="var(--color-neutral)" opacity={0.55} />)}
          {a.map((n, i) => n > 0 && <rect key={`a${i}`} x={(i * W) / BINS + 1} width={W / BINS - 2} y={H + 1} height={(n / peak) * H} fill="var(--color-quantum)" opacity={0.8} />)}
          <line x1={0} x2={W} y1={H + 0.5} y2={H + 0.5} stroke="var(--color-line-strong)" vectorEffect="non-scaling-stroke" />
          {[[before.median_ms, 0, H, 'var(--color-fg-2)'], [after.median_ms, H + 1, 2 * H + 1, 'var(--color-quantum)']].map(([m, y1, y2, c]) => (
            <line key={String(y1)} x1={X(m as number)} x2={X(m as number)} y1={y1 as number} y2={y2 as number} stroke={c as string} strokeDasharray="3 3" vectorEffect="non-scaling-stroke" />
          ))}
        </svg>
        <p className="text-xs text-fg-3">Hybrid · dashed lines are the medians</p>
        <div className="figure mt-1 flex justify-between text-xs text-fg-3">
          {ticks.map((t) => (
            <span key={t}>{t.toFixed(2)} ms</span>
          ))}
        </div>
        {bench.machine && (
          <p className="figure mt-3 text-xs text-fg-3">
            Measured inside the API container: {bench.machine.arch}, {bench.machine.cpus} CPUs, Linux {bench.machine.kernel}, Python{' '}
            {bench.machine.python}, {bench.machine.openssl}
          </p>
        )}
        <div className="mt-4 grid gap-6 md:grid-cols-2">
          <table className="w-full text-left text-[14px]">
            <thead className="text-[13px] text-fg-3">
              <tr>
                <th className="py-1 font-normal" />
                <th className="py-1 font-normal">Median</th>
                <th className="py-1 font-normal">p95</th>
                <th className="py-1 font-normal">Succeeded</th>
              </tr>
            </thead>
            <tbody className="figure tabular-nums">
              {([['Classical', before], ['Hybrid', after]] as const).map(([k, m]) => (
                <tr key={k} className="border-t border-line">
                  <th className="py-1.5 font-sans font-normal text-fg">{k}</th>
                  <td>{ms(m.median_ms)}</td>
                  <td>{ms(m.p95_ms)}</td>
                  <td>
                    {m.succeeded} of {m.handshakes}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <table className="w-full text-left text-[14px]">
            <thead className="text-[13px] text-fg-3">
              <tr>
                <th className="py-1 font-normal">Round</th>
                <th className="py-1 font-normal">Classical</th>
                <th className="py-1 font-normal">Hybrid</th>
              </tr>
            </thead>
            <tbody className="figure tabular-nums">
              {rounds.map((r, k) => (
                <tr key={k} className="border-t border-line">
                  <th className="py-1.5 font-normal">{k + 1}</th>
                  <td>{ms(r.classical)}</td>
                  <td className={r.hybrid > r.classical ? 'text-fg' : 'text-fg-3'}>{ms(r.hybrid)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  )
}

function Grid({ before, after }: { before: GridRow[]; after: GridRow[] }) {
  const group = (r?: GridRow) =>
    !r ? <span className="text-fg-3">–</span> : r.group ? <span className={r.group === HYBRID ? 'text-quantum' : 'text-fg'}>{r.group}</span> : <span className="text-exposure">failed: {r.error}</span>
  const bytes = (r?: GridRow) => (r?.bytes_read != null ? `${r.bytes_read.toLocaleString()} in · ${r.bytes_written!.toLocaleString()} out` : '')
  return (
    <section className="surface overflow-hidden">
      <header className="border-b border-line px-6 py-4">
        <h2 className="font-serif text-xl font-normal">Which group each client got</h2>
        <p className="mt-1 text-[13px]">
          One handshake per client, before and after. The group is the one payments-api reports it negotiated, so every client is read the
          same way. Bytes on the wire come from OpenSSL's own count of the handshake.
        </p>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[680px] text-left text-[14px]">
          <thead className="text-[13px] text-fg-3">
            <tr>
              <th className="px-6 py-2 font-normal">Client</th>
              <th className="px-3 py-2 font-normal">Before</th>
              <th className="px-3 py-2 font-normal">After</th>
              <th className="px-6 py-2 font-normal">Handshake bytes, before → after</th>
            </tr>
          </thead>
          <tbody>
            {after.map((r) => {
              const b = before.find((x) => x.client === r.client)
              return (
                <tr key={r.client} className="border-t border-line">
                  <th className="px-6 py-2.5 font-normal">
                    <span className="text-fg">{r.client}</span>
                    <span className="figure block text-xs text-fg-3">{r.version}</span>
                  </th>
                  <td className="figure px-3 py-2.5">{group(b)}</td>
                  <td className="figure px-3 py-2.5">{group(r)}</td>
                  <td className="figure px-6 py-2.5 text-[13px] text-fg-2">{bytes(b) && `${bytes(b)} → ${bytes(r)}`}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <p className="border-t border-line px-6 py-3 text-[13px] text-fg-3">
        OpenSSL 3.0 has no ML-KEM, so it falls back to X25519 and keeps working: that is what "hybrid" buys during a migration. A client
        on OpenSSL 3.5 sends its post-quantum key share even before the server supports it, which is why its bytes out don't change.
      </p>
    </section>
  )
}
