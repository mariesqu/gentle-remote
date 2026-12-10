import type { FeedState } from './feed'

/** Why the reply box cannot send right now, or null when it can. A working flag the bridge does not report
 * (null) is left to the host, which refuses a prompt while the session is busy. */
export function blockedReason(feed: Pick<FeedState, 'status' | 'working' | 'questionOpen' | 'epoch' | 'revision'>): string | null {
  if (feed.status !== 'live' || feed.epoch === null || feed.revision === null) return 'Replies are available once the session is live.'
  if (feed.questionOpen) return 'A question is waiting for you. Answer it first.'
  if (feed.working === true) return 'The Mac is working. You can reply when it is idle.'
  return null
}
