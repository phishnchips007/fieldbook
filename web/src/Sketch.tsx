// The two drawn moments of the notebook: core samples and the dial. Both use one set of
// hatch and stipple patterns, so a classification looks the same wherever it is drawn.
import { useEffect, useState, type ReactNode } from 'react'
import type { Cls, Observation, Scan } from './api'
import { rows, stats, type Row } from './derive'
import { CLASS, FUNCTIONS } from './ui'

type Tone = 'q' | 'x' | 'n' | 'r'
export const tone = (c: Cls): Tone =>
  c === 'hybrid-pq' || c === 'pq' ? 'q' : c === 'quantum-vulnerable' ? 'x' : c === 'symmetric-review' ? 'n' : 'r'
const INK = { q: '#0f766e', x: '#be123c', n: '#8a8172', r: '#b45309', ink: '#1f1b16', muted: '#756c60', paper: '#f7f4ee', card: '#fdfbf7' }
const FILL: Record<Tone, string> = { q: 'url(#sk-stip)', x: 'url(#sk-hatch)', n: 'url(#sk-dots)', r: 'url(#sk-amber)' }
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches

/** Patterns and the pencil filter, defined once for every drawing on the page. */
export function SketchDefs() {
  return (
    <svg width="0" height="0" className="absolute" aria-hidden>
      <defs>
        <pattern id="sk-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="6" height="6" fill="#fbe4e8" />
          <line x1="0" y1="0" x2="0" y2="6" stroke={INK.x} strokeWidth="1.6" />
        </pattern>
        <pattern id="sk-dots" width="6" height="6" patternUnits="userSpaceOnUse">
          <rect width="6" height="6" fill="#efe9df" />
          <circle cx="3" cy="3" r="1" fill={INK.n} />
        </pattern>
        <pattern id="sk-stip" width="5" height="5" patternUnits="userSpaceOnUse">
          <rect width="5" height="5" fill={INK.q} />
          <circle cx="1.5" cy="1.5" r=".7" fill="#5eead4" opacity=".5" />
        </pattern>
        <pattern id="sk-amber" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)">
          <rect width="8" height="8" fill="#fbf0e2" />
          <line x1="0" y1="0" x2="0" y2="8" stroke={INK.r} strokeWidth="1" strokeDasharray="2 2" />
        </pattern>
        {/* Wobbles a stroke slightly so outlines read as drawn by hand. */}
        <filter id="sk-pencil" x="-5%" y="-5%" width="110%" height="110%">
          <feTurbulence type="fractalNoise" baseFrequency=".04" numOctaves="2" seed="4" result="n" />
          <feDisplacementMap in="SourceGraphic" in2="n" scale="2.4" />
        </filter>
      </defs>
    </svg>
  )
}

/** A shield, half crosshatched: the product mark. */
export function BrandMark({ size = 28 }: { size?: number }) {
  const shield = 'M16 4l10 3.8v7c0 6.2-4.2 11-10 13.4C10.2 25.8 6 21 6 14.8v-7z'
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <clipPath id="sk-mark">
        <path d={shield} />
      </clipPath>
      <g clipPath="url(#sk-mark)" stroke={INK.q} strokeWidth="1.3">
        <path d="M2 12L14 0M2 18L16 4M2 24L16 10M2 30L16 16M4 34L16 22" />
      </g>
      <g clipPath="url(#sk-mark)" stroke={INK.x} strokeWidth="1.1" opacity=".75">
        <path d="M16 6l14 14M16 12l12 12M16 18l10 10" />
      </g>
      <path d={shield} fill="none" stroke={INK.ink} strokeWidth="1.8" strokeLinejoin="round" filter="url(#sk-pencil)" />
      <path d="M16 4.5v23" stroke={INK.ink} strokeWidth="1.4" />
    </svg>
  )
}

const label = (o: Observation) => `${o.target} · ${FUNCTIONS[o.function]?.label ?? o.function}: ${o.algorithm ?? o.status} (${CLASS[o.classification].label})`
const assessed = (r: Row) => r.kex?.status === 'observed'

// ---------------------------------------------------------------- core samples

const LAYERS = [
  ['key_exchange', 'KEX', 64],
  ['server_auth', 'Sig', 40],
  ['cert_key', 'Cert key', 40],
  ['cert_signature', 'CA sig', 32],
  ['host_key', 'Host key', 40],
  ['symmetric', 'Cipher', 32],
] as const

export function Cores({ scan, onOpen }: { scan: Scan; onOpen: (o: Observation) => void }) {
  const all = rows(scan)
  const W = 1296, top = 76, left = 96
  const pitch = (W - left - 16) / Math.max(all.length, 1)
  const colW = Math.min(92, pitch * 0.64)
  const depth = LAYERS.reduce((s, l) => s + l[2], 0)
  // Margin notes for the first TLS service whose key exchange is hybrid but whose identity is still classical.
  const pick = stats(scan).hybridButClassicalAuth.find((r) => r.target.protocol === 'tls')
  const pickAt = pick ? all.findIndex((r) => r.target.name === pick.target.name) : -1
  const sig = pick?.cells.server_auth
  return (
    <svg viewBox={`0 0 ${W} 440`} className="block h-auto w-full" role="img" aria-label="Core samples: one column per service, layered by cryptographic function">
      {/* Depth ruler */}
      <g stroke={INK.muted}>
        <line x1={76} x2={76} y1={top} y2={top + depth} />
        {LAYERS.reduce<{ y: number; els: ReactNode[] }>(
          (acc, [f, short, h]) => {
            acc.els.push(
              <g key={f}>
                <line x1={64} x2={76} y1={acc.y} y2={acc.y} />
                <text x={60} y={acc.y + h / 2 + 4} textAnchor="end" fontSize={11} fontFamily="JetBrains Mono" fill={INK.muted} stroke="none">
                  {short}
                </text>
              </g>,
            )
            acc.y += h
            return acc
          },
          { y: top, els: [] },
        ).els}
      </g>
      {all.map((r, i) => {
        const x = left + i * pitch, cx = x + colW / 2
        let y = top
        return (
          <g key={r.target.name}>
            <text x={cx} y={40} textAnchor="middle" fontSize={14} fontWeight={500} fill={INK.ink}>{r.target.name}</text>
            <text x={cx} y={58} textAnchor="middle" fontSize={11} fontFamily="JetBrains Mono" fill={INK.muted}>
              {r.target.protocol}:{r.target.port}
            </text>
            <g className="sk-drill" style={{ animationDelay: `${200 + i * 110}ms` }}>
              {!assessed(r) ? (
                <g className="cursor-pointer" onClick={() => r.kex && onOpen(r.kex)}>
                  <rect x={x + 0.75} y={top + 0.75} width={colW - 1.5} height={118} rx={10} fill={INK.card} stroke={INK.r} strokeDasharray="4 3" />
                  <text x={cx} y={top + 56} textAnchor="middle" fontSize={12} fill={INK.r}>No core</text>
                  <text x={cx} y={top + 72} textAnchor="middle" fontSize={12} fill={INK.r}>
                    {r.kex?.classification === 'unsupported' ? 'unsupported' : 'unreachable'}
                  </text>
                  {r.kex && <title>{label(r.kex)}</title>}
                </g>
              ) : (
                <>
                  {LAYERS.map(([f, , h]) => {
                    const c = r.cells[f], y0 = y
                    y += h
                    if (c === 'n/a' || !c) return <rect key={f} x={x} y={y0} width={colW} height={h} fill={INK.paper} />
                    return (
                      <g key={f} className="cursor-pointer transition-[filter] hover:brightness-90" onClick={() => onOpen(c)}>
                        <rect x={x} y={y0} width={colW} height={h} fill={FILL[tone(c.classification)]} />
                        <line x1={x} x2={x + colW} y1={y} y2={y} stroke={INK.ink} strokeOpacity={0.35} />
                        <title>{label(c)}</title>
                      </g>
                    )
                  })}
                  <rect x={x + 0.75} y={top + 0.75} width={colW - 1.5} height={depth - 1.5} rx={10} fill="none" stroke={INK.ink} strokeWidth={1.5} filter="url(#sk-pencil)" pointerEvents="none" />
                </>
              )}
            </g>
          </g>
        )
      })}
      {pick && typeof sig === 'object' && (
        <g fontFamily="Caveat, cursive" fontSize={24} fill={INK.ink}>
          {[
            [top + 32, 362, INK.q, `key exchange is hybrid: ${pick.kex!.algorithm}`],
            [top + 84, 398, INK.x, `but it still proves itself with ${sig.algorithm}`],
          ].map(([ly, ny, c, text], k) => {
            const x = left + pickAt * pitch + colW, out = x + 16 + k * 12
            return (
              <g key={k}>
                <circle cx={x - 8} cy={ly} r={3} fill={c as string} />
                <path
                  d={`M${x - 8},${ly} H${out} V${ny} H${out + 40}`}
                  fill="none" stroke={c as string} strokeWidth={1.3} pathLength={1}
                  className="sk-leader" style={{ animationDelay: `${1300 + k * 200}ms` }}
                />
                <text x={out + 48} y={(ny as number) + 6} className="sk-fade" style={{ animationDelay: `${1700 + k * 200}ms` }}>{text}</text>
              </g>
            )
          })}
        </g>
      )}
    </svg>
  )
}

// ---------------------------------------------------------------- the dial

const RINGS = [
  ['key_exchange', 'Key exchange'],
  ['auth', 'Authentication'],
  ['cert_key', 'Certificate key'],
  ['cert_signature', 'CA signature'],
  ['symmetric', 'Bulk cipher'],
] as const
const cellOf = (r: Row, f: string) =>
  f === 'auth' ? (r.cells.server_auth !== 'n/a' ? r.cells.server_auth : r.cells.host_key) : r.cells[f]
const pt = (rad: number, deg: number) => [rad * Math.sin((deg * Math.PI) / 180), -rad * Math.cos((deg * Math.PI) / 180)]
function arc(r1: number, r2: number, a1: number, a2: number) {
  const [x1, y1] = pt(r2, a1), [x2, y2] = pt(r2, a2), [x3, y3] = pt(r1, a2), [x4, y4] = pt(r1, a1)
  const big = a2 - a1 > 180 ? 1 : 0
  return `M${x1} ${y1}A${r2} ${r2} 0 ${big} 1 ${x2} ${y2}L${x3} ${y3}A${r1} ${r1} 0 ${big} 0 ${x4} ${y4}Z`
}
const R0 = 96, RW = 34, GAP = 6
const OUTER = R0 + RINGS.length * (RW + GAP) + 8
const scrambled = (k: number) => (k % 2 ? -1 : 1) * (90 + k * 47)

/** Rings are functions, sectors are services. The rings start scrambled and turn into line
 *  as each service is read, like a combination lock. */
export function Dial({ scan, onOpen }: { scan: Scan; onOpen: (o: Observation) => void }) {
  const all = rows(scan)
  const N = all.length, STEP = 360 / Math.max(N, 1)
  const [read, setRead] = useState(() => (reduced() ? N : 0))
  const [focus, setFocus] = useState<number | null>(null)
  const [pinned, setPinned] = useState(false)
  useEffect(() => {
    if (read >= N) return
    const t = setTimeout(() => setRead((n) => n + 1), read === 0 ? 500 : 280)
    return () => clearTimeout(t)
  }, [read, N])
  const left = 1 - read / N
  const pointerAt = focus ?? (read > 0 && read < N ? read - 1 : null)
  const shown = focus === null ? null : all[focus]

  return (
    <div className="grid gap-8 p-6 lg:grid-cols-[minmax(0,1fr)_320px] lg:p-8">
      <svg
        viewBox="-410 -360 820 720"
        className="mx-auto block aspect-[820/720] w-full max-w-[720px] overflow-visible"
        role="img"
        aria-label="Dial: rings are cryptographic functions, sectors are services"
        onMouseLeave={() => !pinned && setFocus(null)}
      >
        {/* Bezel ticks: the dial's engraving */}
        <circle r={OUTER + 22} fill="none" stroke={INK.ink} strokeOpacity={0.12} filter="url(#sk-pencil)" />
        {Array.from({ length: 120 }, (_, i) => {
          const major = N > 0 && (i * 3) % STEP < 0.01
          const [x1, y1] = pt(OUTER + 2, i * 3), [x2, y2] = pt(OUTER + (major ? 18 : i % 5 === 0 ? 10 : 6), i * 3)
          return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke={INK.ink} strokeOpacity={major ? 0.9 : 0.28} strokeWidth={major ? 1.5 : 1} />
        })}
        {all.map((r, i) => {
          const mid = i * STEP + STEP / 2, [x, y] = pt(OUTER + 40, mid)
          const anchor = mid < 15 || mid > 345 || Math.abs(mid - 180) < 15 ? 'middle' : mid > 180 ? 'end' : 'start'
          return (
            <text key={r.target.name} x={x} y={y} textAnchor={anchor} dominantBaseline="middle" fontFamily="JetBrains Mono" fontSize={12}
              fill={assessed(r) ? INK.muted : INK.r} fontWeight={focus === i ? 600 : 400}>
              {r.target.name}
            </text>
          )
        })}
        {RINGS.map(([f], k) => {
          const r1 = R0 + k * (RW + GAP), r2 = r1 + RW
          return (
            <g key={f} style={{ transform: `rotate(${scrambled(k) * left}deg)`, transition: 'transform 1.1s var(--ease-instrument)' }}>
              <circle r={(r1 + r2) / 2} fill="none" stroke={INK.ink} strokeOpacity={0.05} strokeWidth={RW} />
              {all.map((row, i) => {
                const o = assessed(row) ? cellOf(row, f) : row.kex
                const a1 = i * STEP + 1.2, a2 = (i + 1) * STEP - 1.2
                if (!o || o === 'n/a') return <path key={i} d={arc(r1 + 14, r2 - 14, a1 + 6, a2 - 6)} fill={INK.ink} fillOpacity={0.1} />
                const dim = focus !== null && focus !== i
                return (
                  <path
                    key={i}
                    d={arc(r1, r2, a1, a2)}
                    fill={FILL[assessed(row) ? tone(o.classification) : 'r']}
                    stroke={INK.ink} strokeOpacity={0.35}
                    className="cursor-pointer transition-opacity duration-300"
                    opacity={i >= read ? 0 : dim ? 0.2 : !assessed(row) && k > 0 ? 0.45 : 1}
                    onMouseEnter={() => !pinned && setFocus(i)}
                    onClick={() => {
                      setFocus(i)
                      setPinned(true)
                      onOpen(o)
                    }}
                  >
                    <title>{label(o)}</title>
                  </path>
                )
              })}
            </g>
          )
        })}
        <circle r={R0 - 12} fill={INK.card} stroke={INK.ink} strokeOpacity={0.3} filter="url(#sk-pencil)" />
        <text y={-4} textAnchor="middle" fontFamily="JetBrains Mono" fontSize={30} fill={INK.ink}>{read}</text>
        <text y={20} textAnchor="middle" fontSize={12} fill={INK.muted}>of {N} services read</text>
        <g
          style={{ transform: `rotate(${pointerAt === null ? 0 : pointerAt * STEP + STEP / 2}deg)`, transition: 'transform .5s var(--ease-instrument), opacity .3s' }}
          opacity={pointerAt === null ? 0 : 1}
        >
          <path d={`M0 ${-(R0 - 10)}L0 ${-(OUTER + 4)}`} stroke={INK.ink} strokeWidth={2} />
          <path d={`M-6 ${-(OUTER + 14)}L6 ${-(OUTER + 14)}L0 ${-(OUTER + 4)}Z`} fill={INK.ink} />
        </g>
      </svg>

      <div className="self-center">
        {shown ? (
          <ServiceNote row={shown} onOpen={onOpen} onClear={() => { setFocus(null); setPinned(false) }} />
        ) : (
          <>
            <p>Each ring is one cryptographic function, key exchange at the centre. Each sector is one service. Hover a sector to read it; select one for its evidence.</p>
            <ul className="mt-6 grid gap-2 text-[13px]">
              {([['q', 'Hybrid or post-quantum'], ['x', 'Quantum-vulnerable'], ['n', 'Symmetric, review'], ['r', 'Not assessed']] as const).map(([t, l]) => (
                <li key={t} className="flex items-center gap-2">
                  <svg width="18" height="12" aria-hidden className="rounded-[2px] border border-line-strong"><rect width="18" height="12" fill={FILL[t]} /></svg>
                  {l}
                </li>
              ))}
            </ul>
            <dl className="mt-6 text-[13px]">
              {RINGS.map(([f, l]) => {
                const obs = all.filter(assessed).map((r) => cellOf(r, f)).filter((o): o is Observation => typeof o === 'object')
                return (
                  <div key={f} className="flex justify-between gap-4 border-t border-line py-2">
                    <dt>{l}</dt>
                    <dd className="figure text-fg">
                      {obs.filter((o) => o.classification === 'quantum-vulnerable').length} of {obs.length} vulnerable
                    </dd>
                  </div>
                )
              })}
            </dl>
          </>
        )}
      </div>
    </div>
  )
}

function ServiceNote({ row, onOpen, onClear }: { row: Row; onOpen: (o: Observation) => void; onClear: () => void }) {
  return (
    <div>
      <p className="figure text-xs text-fg-3">
        {row.target.protocol}:{row.target.port} · {row.target.zone}
      </p>
      <h3 className="mt-1 font-serif text-2xl font-normal">{row.target.name}</h3>
      {!assessed(row) ? (
        <p className="mt-3">{row.kex?.note}. No function could be assessed. This is not a pass.</p>
      ) : (
        <dl className="mt-4 text-[13px]">
          {RINGS.map(([f, l]) => {
            const o = cellOf(row, f)
            if (typeof o !== 'object') return null
            return (
              <div key={f} className="grid grid-cols-[112px_minmax(0,1fr)] gap-3 border-t border-line py-2">
                <dt>{l}</dt>
                <dd>
                  <button onClick={() => onOpen(o)} className="figure block max-w-full truncate text-left text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg" title={o.algorithm ?? undefined}>
                    {o.algorithm}
                  </button>
                  <span className="mt-0.5 inline-flex items-center gap-1.5 text-xs" style={{ color: INK[tone(o.classification)] }}>
                    <span className="size-2 rounded-full" style={{ background: INK[tone(o.classification)] }} />
                    {CLASS[o.classification].label}
                  </span>
                </dd>
              </div>
            )
          })}
        </dl>
      )}
      <button onClick={onClear} className="mt-4 text-[13px] text-fg-3 underline underline-offset-4 hover:text-fg">
        Back to all rings
      </button>
    </div>
  )
}
