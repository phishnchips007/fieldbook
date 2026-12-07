export type Cls = 'quantum-vulnerable' | 'hybrid-pq' | 'pq' | 'symmetric-review' | 'unknown' | 'unsupported'

export type Observation = {
  id: string
  target: string
  protocol: 'tls' | 'ssh'
  function: string
  algorithm: string | null
  status: 'observed' | 'unknown' | 'unsupported'
  params: Record<string, unknown>
  note: string | null
  classification: Cls
  rule: string
  evidence_id: string
}

export type Target = {
  name: string
  port: number
  protocol: 'tls' | 'ssh'
  zone: 'public' | 'internal'
  ip: string | null
  error: string | null
}

export type Scan = {
  id: string
  status: string
  started_at: string
  finished_at: string | null
  tools: Record<string, string | null>
  targets: Target[]
  observations: Observation[]
}

export type ScanSummary = { id: string; status: string; started_at: string; finished_at: string | null; targets: number; probes: number }

export type Evidence = {
  id: string
  target: string
  probe: string
  command: string[]
  output: string
  sha256: string
  started_at: string
  duration_ms: number
  exit_code: number | null
  error: string | null
}

export type Rule = { id: string; class: Cls; source: string; note: string | null; functions: string[] }

export type PlanInput = { name: string; value: string | number | null; source: 'observed' | 'declared' | 'missing'; ref: string | null }
export type PlanItem = {
  service: string
  lane: 'hndl' | 'auth'
  tier: 'first' | 'soon' | 'plan' | 'investigate' | 'needs-input'
  rule: string
  reason: string
  inputs: PlanInput[]
  observation_ids: string[]
}
export type Claim = {
  id: string
  text: string
  kind: 'fact' | 'inference' | 'recommendation' | 'uncertainty'
  observation_ids: string[]
  citation_ids: string[]
  quoted_spans: string[]
  lane: PlanItem['lane'] | null
  service: string | null
  status: 'accepted' | 'rejected'
  problems: string[]
}
export type Passage = { id: string; doc_id: string; title: string; publisher: string; status: 'final' | 'draft'; url: string; section: string; text: string }
export type PlanSource = 'baseline' | 'analyst'
export type Plan = {
  scan_id: string
  source: PlanSource
  has_analysis: boolean
  items: PlanItem[]
  claims: Claim[]
  passages: Record<string, Passage>
  usage?: { model: string; input_tokens: number; output_tokens: number }[]
  first_pass?: { claims: number; rejected: number }
  repaired?: number
}

type Call = { model: string; input_tokens: number; output_tokens: number; prompt_sha256: string; prompt_chars: number; cost_usd: number | null }
export type Rejected = Pick<Claim, 'id' | 'lane' | 'service' | 'kind' | 'text' | 'problems'>
type Cite = Pick<Passage, 'id' | 'publisher' | 'title' | 'section' | 'status'>
type StepBase = { finished_at: string; duration_ms: number }
/** One step of an analyst run, as the graph recorded it. */
export type TraceStep = StepBase &
  (
    | { step: 'retrieve'; searches: { query: string; passages: Cite[] }[] }
    | ({ step: 'write'; claims: number; accepted: number; rejected: Rejected[] } & Call)
    | ({ step: 'repair'; asked: number; returned: number; accepted: number; rejected: Rejected[] } & Call)
    | { step: 'report'; claims: number; accepted: number; rejected: number; passages_cited: number }
  )
export type RunSummary = { run_id: string; created_at: string; usage: Call[]; claims: number; rejected: number; repaired: number; cost_usd: number | null }
export type Run = { run_id: string; scan_id: string; started_at: string; finished_at: string; trace: TraceStep[]; usage: Call[]; cost_usd: number | null }

export type ScanEvent = { seq: number; ts: string; kind: string; target: string | null; data: Record<string, unknown> }

export type TopoLane = { class: Cls; observation_id: string | null } | null
export type TopoNode = {
  id: string
  kind: 'service' | 'ca' | 'declared'
  label?: string
  zone?: string
  protocol?: string
  key_algorithm?: string | null
  lanes: { hndl?: TopoLane; auth?: TopoLane }
}
export type TopoEdge = {
  source: string
  target: string
  provenance: 'observed' | 'declared'
  label: string
  observation_id?: string
  evidence_id?: string
  ref?: string
}
export type Topology = { nodes: TopoNode[]; edges: TopoEdge[] }

type EvalSummary = { correct: string; grounding: number | null; unsupported: number | null; citation_validity: number | null; abstention: string }
export type RecommendationEval = {
  date: string
  scenarios: number
  runs: number
  models: string[]
  calls: number
  cost_usd: number | null
  summary: { baseline: EvalSummary; analyst?: EvalSummary }
}

export type Benchmark = { handshakes: number; succeeded: number; failed: number; median_ms: number; p95_ms: number; samples_ms: number[] }
export type GridRow = { client: string; library: string; version?: string; group: string | null; error: string | null; bytes_read: number | null; bytes_written: number | null }
export type Measured = { at: string; grid: GridRow[] }
export type Comparison = { classical: Benchmark; hybrid: Benchmark; rounds: { classical: number; hybrid: number }[]; per_round: number; machine?: { arch: string; cpus: number; kernel: string; python: string; openssl: string } }
export type LabChange = {
  id: string
  target: string
  from: 'classical' | 'hybrid'
  to: 'classical' | 'hybrid'
  state: 'proposed' | 'running' | 'applied' | 'failed' | 'rolled-back'
  proposed_at: string
  lines: { from: string; to: string }
  approved?: { by: string; at: string }
  rollback?: { by: string; at: string }
  before?: Measured
  after?: Measured
  benchmark?: Comparison
  rescan?: Observation[]
  gaps?: string[]
  error?: string
  finished_at?: string
  rolled_back_at?: string
  rollback_group?: string
}
export type LabStatus = { seq: number; line: string; ok: boolean; message: string; at: string; profile: 'classical' | 'hybrid' | null }
export type LabState = { enabled: boolean; target: string; status: LabStatus | null; change: LabChange | null }
export type LabStep = { step: string; at: string; [k: string]: unknown }

/**
 * The replay build (`npm run build:replay`) reads one recorded run from static files instead of
 * the API: /api/scans/x/plan?source=analyst becomes replay/api/scans/x/plan.analyst.json.
 */
export const REPLAY = import.meta.env.VITE_REPLAY === '1'
export const url = (path: string) =>
  REPLAY ? `${import.meta.env.BASE_URL}replay${path.replace('?source=', '.')}${/\.\w+$/.test(path.split('/').pop()!) ? '' : '.json'}` : path

const time = (ts: string) => Date.parse(ts.replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1'))

/**
 * Follows an event stream until `handle` returns true. Live: Server-Sent Events from the API.
 * Replay build: the recorded log, played back at its recorded pace with each gap held between
 * 0.3 and 1.5 s, so a half-second survey can be watched and a 100-second model call doesn't drag.
 */
function listen(live: string, recorded: string, kinds: string[], handle: (e: ScanEvent) => boolean | void): () => void {
  if (!REPLAY) {
    const es = new EventSource(live)
    for (const k of kinds) es.addEventListener(k, (m) => handle(JSON.parse((m as MessageEvent).data)) && es.close())
    return () => es.close()
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  let stopped = false
  void get<ScanEvent[]>(recorded).then((rows) => {
    const events = (rows ?? []).filter((e) => kinds.includes(e.kind))
    const next = (i: number) => {
      if (stopped || i >= events.length || handle(events[i])) return
      const gap = i + 1 < events.length ? time(events[i + 1].ts) - time(events[i].ts) : 0
      timer = setTimeout(() => next(i + 1), Math.min(Math.max(gap, 300), 1500))
    }
    next(0)
  })
  return () => {
    stopped = true
    clearTimeout(timer)
  }
}

async function post<T>(path: string, body?: object): Promise<T> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'X-Fieldbook-Client': 'web', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  })
  const out = await r.json()
  if (!r.ok) throw new Error(typeof out.detail === 'string' ? out.detail : `${path}: ${r.status}`)
  return out
}

async function get<T>(path: string): Promise<T | null> {
  const r = await fetch(url(path))
  if (r.status === 404) return null
  if (!r.ok) throw new Error(`${path}: ${r.status}`)
  return r.json()
}

export const api = {
  latest: () => get<Scan>('/api/scans/latest'),
  scans: () => get<ScanSummary[]>('/api/scans').then((s) => s ?? []),
  plan: (scanId: string, source: PlanSource) => get<Plan>(`/api/scans/${scanId}/plan?source=${source}`),
  /** Starts a paid analyst run in the background; follow it with followRun. */
  async analyse(scanId: string): Promise<string> {
    const r = await fetch(`/api/scans/${scanId}/analysis`, { method: 'POST', headers: { 'X-Fieldbook-Client': 'web' } })
    const body = await r.json()
    if (!r.ok) throw new Error(body.detail ?? `the analyst failed (${r.status})`)
    return body.run_id
  },
  runs: (scanId: string) => get<RunSummary[]>(`/api/scans/${scanId}/analyses`).then((r) => r ?? []),
  run: (runId: string) => get<Run>(`/api/analyses/${runId}`),
  followRun(runId: string, onEvent: (kind: string, data: Record<string, unknown>) => void): () => void {
    const path = `/api/analyses/${runId}/events`
    return listen(path, path, ['agent_step', 'analysis_saved', 'analysis_failed'], (e) => {
      onEvent(e.kind, e.data)
      return e.kind !== 'agent_step'
    })
  },
  topology: (scanId: string) => get<Topology>(`/api/scans/${scanId}/topology`),
  lab: () => get<LabState>('/api/lab'),
  labChange: (id: string) => get<LabChange>(`/api/lab/changes/${id}`),
  propose: () => post<LabChange>('/api/lab/changes'),
  approve: (id: string, approver: string) => post<LabChange>(`/api/lab/changes/${id}/approve`, { approver }),
  rollback: (id: string, approver: string) => post<LabChange>(`/api/lab/changes/${id}/rollback`, { approver }),
  /** Each step of a change or rollback; calls onEnd once it is done or fails. */
  followLab(id: string, run: 'apply' | 'rollback', onStep: (s: LabStep) => void, onEnd: (failed: string | null) => void): () => void {
    const path = `/api/lab/changes/${id}/events`
    return listen(`${path}?run=${run}`, `${path}/${run}`, ['lab_step', 'lab_done', 'lab_failed'], (e) => {
      if (e.kind === 'lab_step') return onStep(e.data as LabStep)
      onEnd(e.kind === 'lab_failed' ? String(e.data.reason) : null)
      return true
    })
  },
  recommendationEval: () => get<RecommendationEval>('/api/evaluation/recommendation'),
  rules: () => get<Rule[]>('/api/rules').then((r) => r ?? []),
  evidence: (scanId: string, id: string) => get<Evidence>(`/api/scans/${scanId}/evidence/${encodeURIComponent(id)}`),
  async startScan(): Promise<string> {
    const r = await fetch('/api/scans', { method: 'POST', headers: { 'X-Fieldbook-Client': 'web' } })
    const body = await r.json()
    if (!r.ok) throw new Error(body.detail ?? `scan failed to start (${r.status})`)
    return body.scan_id
  },
  /** Live scan events over Server-Sent Events; closes itself and calls onEnd when the scan ends. */
  follow(scanId: string, onEvent: (e: ScanEvent) => void, onEnd: () => void): () => void {
    const path = `/api/scans/${scanId}/events`
    const kinds = ['scan_started', 'target_queued', 'target_done', 'scan_finished', 'scan_saved', 'scan_failed']
    return listen(path, path, kinds, (e) => {
      onEvent(e)
      if (e.kind !== 'scan_saved' && e.kind !== 'scan_failed') return false
      onEnd()
      return true
    })
  },
}
