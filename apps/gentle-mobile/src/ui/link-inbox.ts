import { linkGate } from '../pairing-link'

// A pairing link opened while the app is running (a warm start) or that started it (a cold start), held at
// the app level so it is not lost when no pairing screen is mounted. It only ever prefills: the pairing
// screen still needs the explicit Connect tap. The link is never logged.

export type PendingLink = { link: string; seq: number }

export function createLinkInbox() {
  const gate = linkGate()
  let pending: PendingLink | null = null
  let seq = 0
  const set = (link: string | null) => {
    if (link === null) return false
    pending = { link, seq: ++seq }
    return true
  }
  return {
    /** `ready`: the pending pairing keys are settled (null: not yet known). A link that comes earlier is held. */
    receive: (url: string, ready: boolean | null): boolean => set(gate.offer(url, { ready, busy: false })),
    /** The keys are settled: hand over a link that was held meanwhile. */
    release: (ready: boolean | null): boolean => set(gate.release({ ready, busy: false })),
    current: (): PendingLink | null => pending,
    /** The pairing screen has the link: it is not pending any more. */
    take(): string | null {
      const link = pending?.link ?? null
      pending = null
      return link
    },
  }
}
