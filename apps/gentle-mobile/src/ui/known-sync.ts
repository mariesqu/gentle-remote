import type { ControllerState } from '../reconnect-controller'

// What to do with each Mac's saved last-known list as its state changes (pure; Root carries it out):
// save while live, store the moment it stops being live, and forget it for good when the Mac is gone
// from the records or its trust is broken (revoked, trust list changed).

export type KnownStatus = 'live' | 'other' | 'forgotten'
export type MacView = { conn: string; state: ControllerState }
export type KnownPlan = { save: string[]; flush: string[]; forget: string[] }

const forgets = (state: ControllerState) =>
  state.kind === 'stopped' && (state.reason.kind === 'revoked' || state.reason.kind === 'trust_list_changed')

/** `before`: each Mac's status at the previous call. Returns the plan and the statuses to pass next time. */
export function planKnown(before: ReadonlyMap<string, KnownStatus>, macs: readonly MacView[]): { plan: KnownPlan; after: Map<string, KnownStatus> } {
  const plan: KnownPlan = { save: [], flush: [], forget: [] }
  const after = new Map<string, KnownStatus>()
  for (const { conn, state } of macs) {
    const was = before.get(conn)
    if (state.kind === 'ready') {
      plan.save.push(conn)
      after.set(conn, 'live')
    } else if (forgets(state)) {
      if (was !== 'forgotten') plan.forget.push(conn)
      after.set(conn, 'forgotten')
    } else {
      if (was === 'live') plan.flush.push(conn)
      after.set(conn, 'other')
    }
  }
  for (const conn of before.keys()) if (!after.has(conn)) plan.forget.push(conn)
  return { plan, after }
}
