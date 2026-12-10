import type { Session } from '../reconnect-controller'

// The last-known session list of each Mac, kept between launches (owner, L30/L31). Names, folders, state
// and times only: the host's list carries no transcript, and this keeps nothing but a fixed set of fields.

export const KEY_PREFIX = 'gentle-last-known-'
const MAX_SESSIONS = 64
const MAX_TEXT = 512
/** An unchanged list is rewritten at most this often (its "as of" time moves with it). */
const REWRITE_MS = 60_000
const STATES = ['working', 'waiting_approval', 'idle', 'unknown'] as const

export type KnownSession = {
  id: string; title: string | null; folder: string | null; state: Session['state']
  lastActivityMs: number | null; pending: number
}
export type KnownList = { asOf: number; sessions: KnownSession[] }
export type KeyValueStore = {
  getItem(key: string): Promise<string | null>
  setItem(key: string, value: string): Promise<void>
  removeItem(key: string): Promise<void>
  /** Optional: lets `prune` find lists of Macs that went away while the app was closed. */
  getAllKeys?(): Promise<readonly string[]>
}

const text = (value: unknown): string | null => (typeof value === 'string' ? value.slice(0, MAX_TEXT) : null)

function known(raw: unknown): KnownSession | null {
  if (typeof raw !== 'object' || raw === null) return null
  const r = raw as Record<string, unknown>
  const id = text(r.id)
  const state = STATES.find(s => s === r.state)
  const activity = r.lastActivityMs
  const pending = r.pending
  if (id === null || state === undefined) return null
  if (activity !== null && !(typeof activity === 'number' && Number.isSafeInteger(activity))) return null
  if (!(typeof pending === 'number' && Number.isSafeInteger(pending) && pending >= 0)) return null
  return { id, title: text(r.title), folder: text(r.folder), state, lastActivityMs: activity, pending }
}

function parse(raw: string | null): KnownList | null {
  if (raw === null) return null
  try {
    const value = JSON.parse(raw) as { asOf?: unknown; sessions?: unknown }
    if (typeof value.asOf !== 'number' || !Array.isArray(value.sessions)) return null
    const sessions: KnownSession[] = []
    for (const item of value.sessions.slice(0, MAX_SESSIONS)) {
      const session = known(item)
      if (session === null) return null
      sessions.push(session)
    }
    return { asOf: value.asOf, sessions }
  } catch { return null }
}

const fromHost = (s: Session): KnownSession => ({
  id: s.id.slice(0, MAX_TEXT), title: s.title_or_folder?.slice(0, MAX_TEXT) ?? null, folder: s.cwd_display?.slice(0, MAX_TEXT) ?? null,
  state: s.state, lastActivityMs: s.last_activity_ms, pending: s.pending_approvals,
})

export function createLastKnown(store: KeyValueStore, now: () => number = () => Date.now()) {
  const cache = new Map<string, { sessions: KnownSession[]; json: string; wroteAt: number | null }>()
  const write = async (conn: string, sessions: KnownSession[]): Promise<KnownList> => {
    const list: KnownList = { asOf: now(), sessions }
    try { await store.setItem(KEY_PREFIX + conn, JSON.stringify(list)) } catch { /* the next save tries again */ }
    return list
  }
  return {
    /** Remember the live list now (written when it changed or a minute has passed). */
    async save(conn: string, sessions: readonly Session[]): Promise<void> {
      const kept = sessions.slice(0, MAX_SESSIONS).map(fromHost)
      const json = JSON.stringify(kept)
      const before = cache.get(conn)
      if (before && before.json === json && before.wroteAt !== null && now() - before.wroteAt < REWRITE_MS) return
      cache.set(conn, { sessions: kept, json, wroteAt: now() })
      await write(conn, kept)
    },
    /** The Mac just stopped being live: store the cached list with this moment as "as of". */
    async flush(conn: string): Promise<KnownList | null> {
      const cached = cache.get(conn)
      if (!cached) return null
      cached.wroteAt = now()
      return write(conn, cached.sessions)
    },
    async load(conn: string): Promise<KnownList | null> {
      try { return parse(await store.getItem(KEY_PREFIX + conn)) } catch { return null }
    },
    /** Remove every saved list whose Mac is not in `keep` (a Mac deleted while the app was not running). */
    async prune(keep: readonly string[]): Promise<void> {
      try {
        const keys = (await store.getAllKeys?.()) ?? []
        for (const key of keys) {
          if (!key.startsWith(KEY_PREFIX) || keep.includes(key.slice(KEY_PREFIX.length))) continue
          cache.delete(key.slice(KEY_PREFIX.length))
          await store.removeItem(key)
        }
      } catch { /* the next start tries again */ }
    },
    /** Like `forget`, but a storage failure is thrown, for callers that must not go on while the list remains. */
    async remove(conn: string): Promise<void> {
      cache.delete(conn)
      await store.removeItem(KEY_PREFIX + conn)
    },
    async forget(conn: string): Promise<void> {
      cache.delete(conn)
      try { await store.removeItem(KEY_PREFIX + conn) } catch { /* nothing to do */ }
    },
  }
}
