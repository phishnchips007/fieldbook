import { useSyncExternalStore } from 'react'
import { api, type TraceStep } from './api'

/**
 * The analyst run in progress, shared by every page: start it on Migration, watch it on Agent
 * activity. It lives outside React so switching pages doesn't lose it.
 */
export type LiveRun = { scanId: string; runId: string; steps: TraceStep[]; status: 'running' | 'saved' | 'failed'; reason?: string }

let live: LiveRun | null = null
const subs = new Set<() => void>()
const set = (r: LiveRun) => {
  live = r
  subs.forEach((f) => f())
}

export function useLiveRun(): LiveRun | null {
  return useSyncExternalStore(
    (f) => (subs.add(f), () => subs.delete(f)),
    () => live,
  )
}

/** Starts a paid run. Resolves when it is saved or fails, so callers can reload what it changed. */
export async function startRun(scanId: string): Promise<LiveRun> {
  return watchRun(scanId, await api.analyse(scanId))
}

/** Follows a run step by step: a live one, or in the replay build a recorded one played back. */
export function watchRun(scanId: string, runId: string): Promise<LiveRun> {
  set({ scanId, runId, steps: [], status: 'running' })
  return new Promise((done) => {
    api.followRun(runId, (kind, data) => {
      if (!live || live.runId !== runId) return
      if (kind === 'agent_step') return set({ ...live, steps: [...live.steps, data as unknown as TraceStep] })
      set({ ...live, status: kind === 'analysis_saved' ? 'saved' : 'failed', reason: data.reason as string | undefined })
      done(live)
    })
  })
}
