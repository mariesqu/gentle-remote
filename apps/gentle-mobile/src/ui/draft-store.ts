import type { PromptContext, PromptOutcome, PromptTarget } from '../prompt-send'

/** What the reply box shows for one session of one Mac. */
export type Draft = { text: string; sending: boolean; note: string | null }
const EMPTY: Draft = { text: '', sending: false, note: null }

/** The reply drafts live here, not in the box: a reconnect unmounts the box, and the typed text, a send
 * in flight and its outcome must be there for the next one. Keyed by `scopeOf(conn, sessionId)`. Memory
 * only, like the feeds; an empty draft takes no room. */
export function createDraftStore(sender: { send: (ctx: PromptContext, target: PromptTarget, text: string) => Promise<PromptOutcome> }) {
  const drafts = new Map<string, Draft>()
  const listeners = new Map<string, Set<() => void>>()

  const get = (scope: string): Draft => drafts.get(scope) ?? EMPTY
  function set(scope: string, next: Draft) {
    if (next.text === '' && !next.sending && next.note === null) drafts.delete(scope)
    else drafts.set(scope, next)
    for (const listener of [...(listeners.get(scope) ?? [])]) listener()
  }

  return {
    /** A snapshot: the same object until the draft changes. */
    get,
    /** Typing. Ignored while a send is out (the box is locked); clears the last outcome. */
    setText(scope: string, text: string) {
      const draft = get(scope)
      if (draft.sending) return
      set(scope, { text, sending: false, note: null })
    },
    /** Send the draft's text. The outcome is stored whether or not a box is mounted: Sent clears the text, a
     * refusal keeps it. A second call while one is out does nothing. */
    async send(scope: string, ctx: PromptContext, target: PromptTarget): Promise<void> {
      const draft = get(scope)
      if (draft.sending) return
      set(scope, { text: draft.text, sending: true, note: null })
      let outcome: PromptOutcome
      try { outcome = await sender.send(ctx, target, draft.text) } catch {
        outcome = { sent: false, message: 'Could not reach your Mac. Tap Send to retry.' }
      }
      set(scope, { text: outcome.sent ? '' : draft.text, sending: false, note: outcome.message })
    },
    subscribe(scope: string, listener: () => void): () => void {
      const set = listeners.get(scope) ?? new Set()
      listeners.set(scope, set)
      set.add(listener)
      return () => { set.delete(listener); if (set.size === 0) listeners.delete(scope) }
    },
  }
}

export type DraftStore = ReturnType<typeof createDraftStore>
