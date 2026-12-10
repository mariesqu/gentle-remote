import type { FrameBus } from '../reconnect-core'
import { applyFrame, emptyFeed, resetFeed, type FeedState } from './feed'

/** At most this many feeds are held at once (a screen drops its own on leaving; this is the backstop). */
export const MAX_FEEDS = 16

export type FeedStore = {
  /** The feed of one session of one Mac; the same `emptyFeed` object when there is none. */
  get(label: string, sessionId: string): FeedState
  drop(label: string, sessionId: string): void
  subscribe(listener: () => void): () => void
  dispose(): void
}

const SEP = '\u0000'

/** Folds the controllers' frames into one in-memory feed per Mac and session. Nothing is persisted. */
export function createFeedStore(frames: FrameBus): FeedStore {
  const feeds = new Map<string, FeedState>()
  const listeners = new Set<() => void>()
  const notify = () => { for (const listener of [...listeners]) listener() }

  const off = frames.subscribe((label, event) => {
    if (event.type === 'reset') {
      let changed = false
      for (const [key, feed] of feeds) {
        if (!key.startsWith(label + SEP)) continue
        feeds.set(key, resetFeed(feed))
        changed = true
      }
      if (changed) notify()
      return
    }
    if (event.type !== 'push') return
    const sessionId = event.frame.session_id
    if (typeof sessionId !== 'string' || sessionId === '') return
    const key = label + SEP + sessionId
    const before = feeds.get(key) ?? emptyFeed
    const after = applyFrame(before, event.frame)
    if (after === before) return
    feeds.delete(key) // re-inserted last: the oldest feed is the first key
    feeds.set(key, after)
    while (feeds.size > MAX_FEEDS) feeds.delete(feeds.keys().next().value as string)
    notify()
  })

  return {
    get: (label, sessionId) => feeds.get(label + SEP + sessionId) ?? emptyFeed,
    drop(label, sessionId) { if (feeds.delete(label + SEP + sessionId)) notify() },
    subscribe(listener) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    dispose() { off(); listeners.clear(); feeds.clear() },
  }
}
