import dagre from '@dagrejs/dagre'
import { Background, BackgroundVariant, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { useEffect, useMemo, useState } from 'react'
import { api, type Observation, type Scan, type TopoEdge, type TopoNode, type Topology as Topo } from './api'
import { CLASS, ClassBadge, Explain } from './ui'

type Lane = 'hndl' | 'auth'
const LANE: Record<Lane, string> = { hndl: 'Key exchange', auth: 'Authentication' }
const W = 216
const H = 84
const TONE_BORDER = { q: 'border-l-quantum', x: 'border-l-exposure', n: 'border-l-neutral', r: 'border-l-review' } as const

// Fixed per scan, so fetched once per scan rather than on every visit.
const cache = new Map<string, Topo>()

type Data = { node: TopoNode; lane: Lane }

export function Topology({ scan, onOpen }: { scan: Scan | null; onOpen: (o: Observation) => void }) {
  const [topo, setTopo] = useState<Topo | null>(scan ? (cache.get(scan.id) ?? null) : null)
  const [error, setError] = useState(false)
  const [lane, setLane] = useState<Lane>('auth')
  const [show, setShow] = useState({ observed: true, declared: true })

  useEffect(() => {
    if (!scan || cache.has(scan.id)) return
    setError(false)
    api.topology(scan.id).then((t) => {
      if (!t) return setError(true)
      cache.set(scan.id, t)
      setTopo(t)
    }, () => setError(true))
  }, [scan])

  const byId = useMemo(() => new Map(scan?.observations.map((o) => [o.id, o])), [scan])
  const edges = useMemo(() => topo?.edges.filter((e) => show[e.provenance]) ?? [], [topo, show])
  const flow = useMemo(() => (topo ? layout(topo.nodes, edges, lane) : null), [topo, edges, lane])

  if (!scan) return <p className="surface px-6 py-16 text-center">Run a survey first. The map is drawn from its results.</p>
  if (error) return <p role="alert" className="surface px-6 py-16 text-center">The map couldn't be drawn for this survey.</p>
  if (!topo || !flow) return <p className="surface px-6 py-16 text-center">Drawing the map…</p>

  const openNode = (n: TopoNode) => {
    const o = n.lanes[lane]?.observation_id
    if (o && byId.get(o)) onOpen(byId.get(o)!)
  }
  const openEdge = (e: TopoEdge) => e.observation_id && byId.get(e.observation_id) && onOpen(byId.get(e.observation_id)!)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div role="tablist" aria-label="Colour services by" className="inline-flex rounded-[10px] border border-line bg-raised p-0.5">
          {(['auth', 'hndl'] as const).map((l) => (
            <button
              key={l}
              role="tab"
              aria-selected={lane === l}
              onClick={() => setLane(l)}
              className="rounded-lg px-3 py-1.5 text-[13px] text-fg-3 hover:text-fg aria-selected:bg-card aria-selected:text-fg aria-selected:shadow-sm"
            >
              {LANE[l]}
            </button>
          ))}
        </div>
        <fieldset className="flex flex-wrap gap-x-5 gap-y-2 text-[13px]">
          <legend className="sr-only">Connections to show</legend>
          <Toggle on={show.observed} set={(v) => setShow((s) => ({ ...s, observed: v }))} line="solid">
            Certificate trust <span className="text-fg-3">· observed</span>
          </Toggle>
          <Toggle on={show.declared} set={(v) => setShow((s) => ({ ...s, declared: v }))} line="dotted">
            Dependencies <span className="text-fg-3">· declared</span>
          </Toggle>
        </fieldset>
        <Explain title="How the map is drawn">
          Solid lines are certificate trust, read from the chain each server sent in its handshake: a CA issued that certificate, so
          moving the service to post-quantum signatures starts with migrating its CA. Dotted lines are dependencies a person declared in
          assets.yaml. Fieldbook never watches traffic, so it doesn't guess connections.
        </Explain>
      </div>

      <section aria-label="Topology map" className="surface h-[440px] overflow-hidden sm:h-[600px]">
        <ReactFlow
          nodes={flow.nodes}
          edges={flow.edges}
          nodeTypes={NODE_TYPES}
          onNodeClick={(_, n) => openNode((n.data as Data).node)}
          onEdgeClick={(_, e) => openEdge(e.data as TopoEdge)}
          nodesConnectable={false}
          forceColorMode="light" // the app is a paper notebook in every system theme
          fitView
          fitViewOptions={{ padding: '40px' }}
          minZoom={0.3}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Lines} gap={24} color="var(--color-line)" />
          <Controls showInteractive={false} position="bottom-right" />
        </ReactFlow>
      </section>

      <Connections nodes={topo.nodes} edges={edges} onOpen={openEdge} />
    </div>
  )
}

function Toggle({ on, set, line, children }: { on: boolean; set: (v: boolean) => void; line: 'solid' | 'dotted'; children: React.ReactNode }) {
  return (
    <label className="inline-flex cursor-pointer items-center gap-2 text-fg">
      <input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} className="accent-ink" />
      <svg aria-hidden width="28" height="6">
        <line x1="1" y1="3" x2="27" y2="3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeDasharray={line === 'dotted' ? '0.5 4' : undefined} />
      </svg>
      {children}
    </label>
  )
}

function layout(nodes: TopoNode[], edges: TopoEdge[], lane: Lane) {
  const g = new dagre.graphlib.Graph()
  g.setGraph({ rankdir: 'TB', nodesep: 32, ranksep: 72, marginx: 8, marginy: 8 })
  g.setDefaultEdgeLabel(() => ({}))
  nodes.forEach((n) => g.setNode(n.id, { width: W, height: H }))
  edges.forEach((e) => g.setEdge(e.source, e.target))
  dagre.layout(g)
  return {
    nodes: nodes.map((n): Node => {
      const p = g.node(n.id)
      return { id: n.id, type: 'site', position: { x: p.x - W / 2, y: p.y - H / 2 }, data: { node: n, lane } satisfies Data, draggable: true }
    }),
    edges: edges.map((e): Edge => {
      const observed = e.provenance === 'observed'
      const stroke = observed ? 'var(--color-ink)' : 'var(--color-fg-3)'
      return {
        id: `${e.source}->${e.target}`,
        source: e.source,
        target: e.target,
        data: e,
        ariaLabel: `${name(e.source)} ${e.label} ${name(e.target)}, ${e.provenance}`,
        style: { stroke, strokeWidth: 1.5, strokeLinecap: 'round', strokeDasharray: observed ? undefined : '0.5 5', cursor: observed ? 'pointer' : 'default' },
        markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 14, height: 14 },
      }
    }),
  }
}

const name = (id: string) => id.replace(/^ca:/, '')

function Site({ data }: NodeProps) {
  const { node: n, lane } = data as Data
  const v = n.lanes[lane]
  const tone = v ? TONE_BORDER[CLASS[v.class].tone] : 'border-l-line-strong'
  const meta =
    n.kind === 'ca'
      ? `Certificate authority · ${n.key_algorithm ?? 'key not seen'}`
      : n.kind === 'declared'
        ? 'Declared only, not in the allowlist'
        : `${n.zone} · ${n.protocol?.toUpperCase()}`
  return (
    <div
      className={`w-[216px] rounded-xl border border-l-4 border-line bg-card px-3 py-2 shadow-sm ${tone} ${v?.observation_id ? 'cursor-pointer hover:shadow-md' : ''}`}
      title={v?.observation_id ? 'Show the evidence' : undefined}
    >
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-line-strong" />
      <p className={`truncate text-[15px] ${n.kind === 'ca' ? 'font-sans font-medium' : 'font-serif'} text-fg`}>{n.label ?? n.id}</p>
      <p className="truncate text-xs text-fg-3">{meta}</p>
      <p className="mt-1">
        {v ? (
          <ClassBadge cls={v.class} compact />
        ) : (
          <span className="text-xs text-fg-3">
            {n.kind === 'ca' && lane === 'hndl' ? 'Not applicable: a CA only signs' : n.kind === 'ca' ? 'Key not sent, not assessed' : 'Not scanned'}
          </span>
        )}
      </p>
      <Handle type="source" position={Position.Bottom} className="!size-1.5 !border-0 !bg-line-strong" />
    </div>
  )
}
const NODE_TYPES = { site: Site }

/** The same connections as a list: readable without the drawing, and on small screens. */
function Connections({ nodes, edges, onOpen }: { nodes: TopoNode[]; edges: TopoEdge[]; onOpen: (e: TopoEdge) => void }) {
  const ca = nodes.filter((n) => n.kind === 'ca')
  const under = (id: string) => edges.filter((e) => e.provenance === 'observed' && e.source === id).length
  return (
    <section className="surface overflow-hidden">
      <header className="border-b border-line px-6 py-4">
        <h2 className="font-serif text-xl font-normal">Connections</h2>
        <p className="mt-1 text-[13px]">
          {ca.length
            ? `${ca.length} certificate authorities appear in the chains seen. ${ca
                .filter((n) => under(n.id))
                .map((n) => `${n.label} issued ${under(n.id)} certificate${under(n.id) === 1 ? '' : 's'}`)
                .join('; ')}.`
            : 'No certificate chains were seen.'}
        </p>
      </header>
      <ul>
        {edges.map((e) => (
          <li key={`${e.source}->${e.target}`} className="grid grid-cols-[minmax(0,1fr)_auto] gap-3 border-t border-line px-6 py-2.5 text-[14px] first:border-t-0">
            <span className="text-fg">
              {name(e.source)} <span className="text-fg-3">{e.label}</span> {name(e.target)}
            </span>
            {e.provenance === 'observed' ? (
              <button onClick={() => onOpen(e)} className="text-[13px] text-fg-3 underline underline-offset-4 hover:text-fg">
                observed in the handshake
              </button>
            ) : (
              <span className="text-[13px] text-fg-3">
                declared in <span className="figure">{e.ref}</span>
              </span>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
