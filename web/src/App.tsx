import { PencilLine } from 'lucide-react'
import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { Activity } from './Activity'
import { Lab } from './Lab'
import { Reports } from './Reports'
import { api, REPLAY, type Observation, type Rule, type Scan, type ScanSummary } from './api'
import { Drawer } from './Drawer'
import { Inventory } from './Inventory'
import { Migration } from './Migration'
import { apply, startLive, type Live } from './LiveScan'
import { Overview } from './Overview'
import { BrandMark, SketchDefs } from './Sketch'

// The map library is large: loaded only when the Topology page is opened.
const Topology = lazy(() => import('./Topology').then((m) => ({ default: m.Topology })))

const PAGES = [
  { id: 'overview', label: 'Overview', title: null, sub: null },
  { id: 'inventory', label: 'Inventory', title: 'Inventory', sub: 'Every observation from the latest survey, with the evidence it came from.' },
  {
    id: 'topology',
    label: 'Topology',
    title: 'Topology',
    sub: 'Which certificate authority each service depends on, and what talks to what. Every line says how it is known.',
  },
  {
    id: 'migration',
    label: 'Migration',
    title: 'Migration plan',
    sub: 'What to change first, in two separate lanes. Every sentence links to its evidence.',
  },
  {
    id: 'lab',
    label: 'Verification lab',
    title: 'Verification lab',
    sub: 'Apply the top change to a lab server, with your approval, and check what actually changed.',
  },
  {
    id: 'reports',
    label: 'Reports',
    title: 'Reports',
    sub: 'Take the results elsewhere: a readable summary, a standard CBOM, the raw inventory and the evidence behind it.',
  },
  {
    id: 'activity',
    label: 'Agent activity',
    title: 'Agent activity',
    sub: 'What the AI analyst did, step by step, and what the validator said about every sentence it wrote.',
  },
] as const
type Page = (typeof PAGES)[number]['id']

function usePage(): Page {
  const read = () => (PAGES.some((p) => `#/${p.id}` === location.hash) ? location.hash.slice(2) : 'overview') as Page
  const [page, setPage] = useState(read)
  useEffect(() => {
    const on = () => setPage(read())
    addEventListener('hashchange', on)
    return () => removeEventListener('hashchange', on)
  }, [])
  return page
}

export function App() {
  const page = usePage()
  const current = PAGES.find((p) => p.id === page)!
  // On a phone the menu scrolls sideways: keep the current page's tab in view.
  useEffect(() => {
    document.querySelector('nav [aria-current=page]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [page])
  const [scan, setScan] = useState<Scan | null>(null)
  const [history, setHistory] = useState<ScanSummary[]>([])
  const [rules, setRules] = useState<Rule[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [live, setLive] = useState<Live | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<Observation | null>(null)
  const closeDrawer = useCallback(() => setOpen(null), [])

  const load = useCallback(async () => {
    try {
      const [s, h, r] = await Promise.all([api.latest(), api.scans(), api.rules()])
      setScan(s)
      setHistory(h)
      setRules(r)
      setState('ready')
    } catch {
      setState('error')
    }
  }, [])
  useEffect(() => void load(), [load])

  const running = !!live && !live.done
  const run = async () => {
    setError(null)
    try {
      const id = REPLAY ? scan!.id : await api.startScan()
      if (REPLAY) location.hash = '#/overview'
      setLive(startLive(id))
      api.follow(id, (e) => setLive((l) => (l ? apply(l, e) : l)), () => void load())
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Scan failed to start')
    }
  }

  return (
    <div className="mx-auto flex min-h-dvh max-w-[1400px] flex-col px-4 sm:px-8">
      <header className="flex flex-wrap items-center gap-x-8 gap-y-4 border-b border-line py-5">
        <a href="#/overview" className="flex items-center gap-3">
          <BrandMark size={32} />
          <span>
            <span className="block font-serif text-[21px] leading-6 text-fg">Fieldbook</span>
            <span className="hidden text-xs text-fg-3 sm:block">Cryptographic field survey</span>
          </span>
        </a>
        <nav aria-label="Main" className="-mx-4 order-last flex w-[calc(100%+2rem)] gap-1 overflow-x-auto px-4 sm:order-none sm:mx-0 sm:w-auto sm:flex-wrap sm:px-0">
          {PAGES.map((p) => (
            <a
              key={p.id}
              href={`#/${p.id}`}
              aria-current={page === p.id ? 'page' : undefined}
              className="shrink-0 rounded-lg px-3 py-1.5 text-sm whitespace-nowrap transition-colors hover:text-fg hover:bg-raised aria-[current=page]:bg-raised aria-[current=page]:text-fg"
            >
              {p.label}
            </a>
          ))}
        </nav>
        {REPLAY ? (
          <p className="ml-auto text-right text-xs text-fg-3">
            <span className="block text-sm text-fg">Recorded run{scan && ` · ${new Date(scan.started_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}`}</span>
            <button onClick={run} disabled={running} className="underline underline-offset-4 hover:text-fg disabled:no-underline">
              {running ? 'Replaying the survey…' : 'Replay the survey'}
            </button>
          </p>
        ) : (
        <button
          onClick={run}
          disabled={running || state !== 'ready'}
          className="ml-auto inline-flex h-9 items-center gap-2 rounded-[10px] bg-ink px-4 text-sm font-medium text-card transition-[transform,opacity] active:scale-[.97] disabled:opacity-60"
        >
          <PencilLine aria-hidden size={16} />
          {running ? 'Surveying…' : 'Run survey'}
        </button>
        )}
      </header>

      <main className="flex-1 py-8">
        {current.title && (
          <div className="mb-6">
            <h1 className="font-serif text-4xl font-normal tracking-[-0.02em]">{current.title}</h1>
            <p className="mt-2">{current.sub}</p>
          </div>
        )}
        {error && <p role="alert" className="mb-4 rounded-xl border border-exposure/30 bg-exposure/5 px-4 py-3 text-fg">{error}</p>}
        {state === 'loading' && <p className="surface px-6 py-16 text-center">Loading…</p>}
        {state === 'error' && (
          <p role="alert" className="surface px-6 py-16 text-center">
            Can't reach the Fieldbook API. Start it with <code className="figure text-fg">make up</code>, then reload.
          </p>
        )}
        {state === 'ready' &&
          (page === 'overview' ? (
            <Overview scan={scan} history={history} live={live} onOpen={setOpen} onRun={run} running={running} />
          ) : page === 'inventory' ? (
            <Inventory scan={scan} onOpen={setOpen} />
          ) : page === 'topology' ? (
            <Suspense fallback={<p className="surface px-6 py-16 text-center">Drawing the map…</p>}>
              <Topology scan={scan} onOpen={setOpen} />
            </Suspense>
          ) : page === 'activity' ? (
            <Activity scan={scan} />
          ) : page === 'lab' ? (
            <Lab />
          ) : page === 'reports' ? (
            <Reports scan={scan} />
          ) : (
            <Migration scan={scan} onOpen={setOpen} />
          ))}
      </main>

      <footer className="flex flex-wrap justify-between gap-2 border-t border-line py-5 text-xs text-fg-3">
        <span className="inline-flex items-center gap-2">
          <span className="font-hand text-[17px] text-fg-2">Field notes from the demonstration lab</span> · scans only allowlisted local services
        </span>
        <span>Fieldbook v0.1 · experimental</span>
      </footer>

      <SketchDefs />
      {open && scan && <Drawer scanId={scan.id} obs={open} rules={rules} onClose={closeDrawer} />}
    </div>
  )
}
