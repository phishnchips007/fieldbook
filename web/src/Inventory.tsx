import { Download, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { Cls, Observation, Scan } from './api'
import { CLASS, ClassBadge, FUNCTIONS } from './ui'

const CLASSES = Object.keys(CLASS) as Cls[]

export function Inventory({ scan, onOpen }: { scan: Scan | null; onOpen: (o: Observation) => void }) {
  const [q, setQ] = useState('')
  const [fn, setFn] = useState('all')
  const [proto, setProto] = useState('all')
  const [classes, setClasses] = useState<Set<Cls>>(new Set())
  const [supported, setSupported] = useState(false)

  const list = useMemo(() => {
    if (!scan) return []
    const needle = q.trim().toLowerCase()
    return scan.observations.filter(
      (o) =>
        (supported || o.function !== 'key_exchange_supported') &&
        (fn === 'all' || o.function === fn) &&
        (proto === 'all' || o.protocol === proto) &&
        (classes.size === 0 || classes.has(o.classification)) &&
        (!needle || `${o.target} ${o.algorithm ?? ''} ${o.function} ${o.note ?? ''}`.toLowerCase().includes(needle)),
    )
  }, [scan, q, fn, proto, classes, supported])

  if (!scan) return <p className="surface px-6 py-16 text-center">Run a scan to build the inventory.</p>

  const toggle = (c: Cls) =>
    setClasses((s) => {
      const n = new Set(s)
      if (n.has(c)) n.delete(c)
      else n.add(c)
      return n
    })

  const download = () => {
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' })
    const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: `${scan.id}.json` })
    a.click()
    URL.revokeObjectURL(a.href)
  }

  const select = 'rounded-lg border border-line bg-raised px-3 py-2 text-[13px] text-fg'
  return (
    <section className="surface overflow-hidden">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-4">
        <label className="relative min-w-60 flex-1">
          <span className="sr-only">Search observations</span>
          <Search aria-hidden size={15} className="absolute top-1/2 left-3 -translate-y-1/2 text-fg-3" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search service, algorithm, note…"
            className="w-full rounded-lg border border-line bg-raised py-2 pr-3 pl-9 text-[13px] text-fg placeholder:text-fg-3"
          />
        </label>
        <label className="sr-only" htmlFor="fn">Function</label>
        <select id="fn" value={fn} onChange={(e) => setFn(e.target.value)} className={select}>
          <option value="all">All functions</option>
          {Object.entries(FUNCTIONS).map(([k, v]) => (
            <option key={k} value={k}>{v.label}</option>
          ))}
        </select>
        <label className="sr-only" htmlFor="proto">Protocol</label>
        <select id="proto" value={proto} onChange={(e) => setProto(e.target.value)} className={select}>
          <option value="all">TLS and SSH</option>
          <option value="tls">TLS</option>
          <option value="ssh">SSH</option>
        </select>
        <button onClick={download} className="inline-flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-[13px] text-fg hover:bg-raised-2">
          <Download aria-hidden size={14} /> Export JSON
        </button>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3">
        {CLASSES.map((c) => (
          <button
            key={c}
            aria-pressed={classes.has(c)}
            onClick={() => toggle(c)}
            className={`rounded-full border px-3 py-1 transition-colors ${classes.has(c) ? `border-line-strong ${CLASS[c].soft}` : 'border-line hover:bg-raised-2'}`}
          >
            <ClassBadge cls={c} compact />
          </button>
        ))}
        <label className="ml-auto inline-flex items-center gap-2 text-[13px]">
          <input type="checkbox" checked={supported} onChange={(e) => setSupported(e.target.checked)} className="accent-quantum" />
          Include supported-group probes
        </label>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left text-[13px]">
          <thead className="text-xs text-fg-3">
            <tr>
              {['Service', 'Function', 'Algorithm', 'Classification', 'Note', ''].map((h) => (
                <th key={h} scope="col" className="px-5 py-3 font-normal">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {list.map((o) => (
              <tr key={o.id} className="border-t border-line hover:bg-raised">
                <td className="px-5 py-2.5 text-fg">
                  {o.target} <span className="figure text-xs text-fg-3">{o.protocol}</span>
                </td>
                <td className="px-5 py-2.5">{FUNCTIONS[o.function]?.label ?? o.function}</td>
                <td className="figure px-5 py-2.5 text-fg">{o.algorithm ?? '—'}</td>
                <td className="px-5 py-2.5"><ClassBadge cls={o.classification} compact /></td>
                <td className="max-w-72 truncate px-5 py-2.5 text-fg-3" title={o.note ?? undefined}>{o.note ?? ''}</td>
                <td className="px-5 py-2.5 text-right">
                  <button onClick={() => onOpen(o)} className="rounded-md px-2 py-1 text-quantum hover:bg-quantum/10">
                    Evidence
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.length === 0 && <p className="px-5 py-10 text-center">No observations match these filters.</p>}
      </div>
      <p className="border-t border-line px-5 py-3 text-xs text-fg-3">
        <span className="figure">{list.length}</span> of <span className="figure">{scan.observations.length}</span> observations
      </p>
    </section>
  )
}
