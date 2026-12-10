import type { FrameBus } from '../reconnect-core'
import { debugApprovalData } from './approvals'
import { applyFrame, emptyFeed, resetFeed, withApproval, type FeedState } from './feed'

/** At most this many feeds are held at once (a screen drops its own on leaving; this is the backstop). */
export const MAX_FEEDS = 16
/** A feed asks the Mac for a fresh snapshot at most this often. */
export const RESYNC_GAP_MS = 10_000

export type FeedStoreOptions = {
  /** Ask for a fresh snapshot of one session (unfollow and follow again). Only called when the phone saw a
   * gap or another epoch: the host resyncs on its own overflow, not on what the phone detects. */
  resync?: (conn: string, sessionId: string) => Promise<unknown> | void
  now?: () => number
  setTimer?: (fn: () => void, ms: number) => unknown
  clearTimer?: (handle: unknown) => void
}

export type FeedStore = {
  /** The feed of one session of one Mac (by connection alias); the same `emptyFeed` object when there is none. */
  get(conn: string, sessionId: string): FeedState
  drop(conn: string, sessionId: string): void
  /** Development only: put a fake approval into a live feed, as if the Mac had sent it. False (and nothing
   * happens) in a release build, and for a feed that is not live. The feed's revision does not move. */
  debugApproval(conn: string, sessionId: string, kind: 'tool' | 'ask_user'): boolean
  subscribe(listener: () => void): () => void
  dispose(): void
}

const SEP = '\u0000'

/** Folds the controllers' frames into one in-memory feed per Mac and session, keyed by the Mac's connection
 * alias (two Macs can share a display label). Nothing is persisted. */
export function createFeedStore(frames: FrameBus, options: FeedStoreOptions = {}): FeedStore {
  const feeds = new Map<string, FeedState>()
  const listeners = new Set<() => void>()
  const lastAsk = new Map<string, number>()
  const waiting = new Map<string, unknown>()
  const now = options.now ?? (() => Date.now())
  const setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms))
  const clearTimer = options.clearTimer ?? ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>))
  const notify = () => { for (const listener of [...listeners]) listener() }
  const keyOf = (conn: string, sessionId: string) => conn + SEP + sessionId

  function cancel(key: string) {
    if (!waiting.has(key)) return
    clearTimer(waiting.get(key))
    waiting.delete(key)
  }

  // At most one request per RESYNC_GAP_MS per session; one that comes sooner waits for a timer, which
  // asks only if the feed is still waiting for a resync by then.
  function ask(conn: string, sessionId: string) {
    if (!options.resync) return
    const key = keyOf(conn, sessionId)
    const t = now()
    const last = lastAsk.get(key)
    if (last !== undefined && t - last < RESYNC_GAP_MS) {
      if (!waiting.has(key)) {
        waiting.set(key, setTimer(() => {
          waiting.delete(key)
          if (feeds.get(key)?.needsResync) ask(conn, sessionId)
        }, RESYNC_GAP_MS - (t - last)))
      }
      return
    }
    lastAsk.set(key, t)
    try { Promise.resolve(options.resync(conn, sessionId)).catch(() => undefined) } catch { /* the next gap asks again */ }
  }

  const off = frames.subscribe((conn, event) => {
    if (event.type === 'reset') {
      let changed = false
      for (const [key, feed] of feeds) {
        if (!key.startsWith(conn + SEP)) continue
        feeds.set(key, resetFeed(feed))
        changed = true
      }
      // The controller redials and resubscribes by itself: nothing left to ask for.
      for (const key of [...waiting.keys()]) if (key.startsWith(conn + SEP)) cancel(key)
      if (changed) notify()
      return
    }
    if (event.type !== 'push') return
    const sessionId = event.frame.session_id
    if (typeof sessionId !== 'string' || sessionId === '') return
    const key = keyOf(conn, sessionId)
    const before = feeds.get(key) ?? emptyFeed
    const after = applyFrame(before, event.frame)
    if (after === before) return
    feeds.delete(key) // re-inserted last: the oldest feed is the first key
    feeds.set(key, after)
    while (feeds.size > MAX_FEEDS) {
      const oldest = feeds.keys().next().value as string
      feeds.delete(oldest)
      cancel(oldest)
      lastAsk.delete(oldest)
    }
    notify()
    if (after.needsResync) ask(conn, sessionId)
  })

  return {
    get: (conn, sessionId) => feeds.get(keyOf(conn, sessionId)) ?? emptyFeed,
    drop(conn, sessionId) {
      const key = keyOf(conn, sessionId)
      cancel(key)
      lastAsk.delete(key)
      if (feeds.delete(key)) notify()
    },
    debugApproval(conn, sessionId, kind) {
      if (typeof __DEV__ === 'undefined' || __DEV__ !== true) return false
      const key = keyOf(conn, sessionId)
      const before = feeds.get(key)
      if (!before || before.status !== 'live') return false
      const after = withApproval(before, debugApprovalData(kind, now()))
      if (after === before) return false
      feeds.set(key, after)
      notify()
      return true
    },
    subscribe(listener) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    dispose() {
      off()
      for (const key of [...waiting.keys()]) cancel(key)
      listeners.clear()
      feeds.clear()
      lastAsk.clear()
    },
  }
}
