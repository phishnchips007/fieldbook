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

export type ScanEvent = { seq: number; ts: string; kind: string; target: string | null; data: Record<string, unknown> }

async function get<T>(path: string): Promise<T | null> {
  const r = await fetch(path)
  if (r.status === 404) return null
  if (!r.ok) throw new Error(`${path}: ${r.status}`)
  return r.json()
}

export const api = {
  latest: () => get<Scan>('/api/scans/latest'),
  scans: () => get<ScanSummary[]>('/api/scans').then((s) => s ?? []),
  rules: () => get<Rule[]>('/api/rules').then((r) => r ?? []),
  evidence: (scanId: string, id: string) => get<Evidence>(`/api/scans/${scanId}/evidence/${encodeURIComponent(id)}`),
  async startScan(): Promise<string> {
    const r = await fetch('/api/scans', { method: 'POST', headers: { 'X-Fieldbook-Client': 'web' } })
    const body = await r.json()
    if (!r.ok) throw new Error(body.detail ?? `scan failed to start (${r.status})`)
    return body.scan_id
  },
  /** Live scan events over Server-Sent Events. Returns an unsubscribe function. */
  follow(scanId: string, onEvent: (e: ScanEvent) => void): () => void {
    const es = new EventSource(`/api/scans/${scanId}/events`)
    const kinds = ['scan_started', 'target_queued', 'target_done', 'scan_finished', 'scan_saved', 'scan_failed']
    for (const k of kinds) es.addEventListener(k, (m) => onEvent(JSON.parse((m as MessageEvent).data)))
    es.addEventListener('scan_saved', () => es.close())
    es.addEventListener('scan_failed', () => es.close())
    return () => es.close()
  },
}
