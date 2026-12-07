import type { Cls, Observation, Scan, Target } from './api'

export const MATRIX = ['key_exchange', 'server_auth', 'cert_key', 'cert_signature', 'host_key', 'symmetric'] as const
const AUTH = ['server_auth', 'cert_key', 'cert_signature', 'host_key']
const NA: Record<Target['protocol'], string[]> = { tls: ['host_key'], ssh: ['server_auth', 'cert_key', 'cert_signature'] }
const TEAL: Cls[] = ['hybrid-pq', 'pq']

export type Row = { target: Target; cells: Record<string, Observation | 'n/a' | undefined>; kex?: Observation }

/** One row per service; the first observation per function is the negotiated one. */
export function rows(scan: Scan): Row[] {
  return scan.targets.map((target) => {
    const cells: Row['cells'] = {}
    for (const f of MATRIX) {
      cells[f] = NA[target.protocol].includes(f)
        ? 'n/a'
        : scan.observations.find((o) => o.target === target.name && o.function === f)
    }
    return { target, cells, kex: cells.key_exchange as Observation | undefined }
  })
}

const assessed = (r: Row) => r.kex?.status === 'observed'
const authObs = (r: Row) => AUTH.map((f) => r.cells[f]).filter((c): c is Observation => typeof c === 'object')

export function stats(scan: Scan) {
  const all = rows(scan)
  const reachable = all.filter(assessed)
  const hybridKex = reachable.filter((r) => TEAL.includes(r.kex!.classification))
  const classicalKex = reachable.filter((r) => r.kex!.classification === 'quantum-vulnerable')
  const classicalAuth = reachable.filter((r) => authObs(r).some((o) => o.classification === 'quantum-vulnerable'))
  const notAssessed = all.filter((r) => !assessed(r))
  const hybridButClassicalAuth = hybridKex.filter((r) => classicalAuth.includes(r))
  return { all, reachable, hybridKex, classicalKex, classicalAuth, notAssessed, hybridButClassicalAuth }
}
