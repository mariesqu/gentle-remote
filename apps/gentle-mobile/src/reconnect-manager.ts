import type { PairedRecord } from './pairing-registration'
import type { ConnectionService } from './connection-service'
import type { ControllerEvent, ControllerState, ReconnectController } from './reconnect-controller'

type Paired = Pick<PairedRecord, 'conn' | 'approve' | 'host' | 'head' | 'state'>

export type ManagerDeps = {
  loadRecords: () => Promise<Paired[]>
  createController: (record: Paired, hooks: { onState: (state: ControllerState) => void; onEvent: (event: ControllerEvent) => void }) => ReconnectController
  service: Pick<ConnectionService, 'update' | 'dispose'>
  /** Every controller event with the label of its Mac. */
  onEvent?: (label: string, event: ControllerEvent) => void
}

/** `approve`: alias of this Mac's approval key. `hostKeyB64`: the host identity key pinned at pairing (its
 * SHA-256 is the host fingerprint every signed request names). Either is absent on a record that lacks it. */
export type MacRow = { conn: string; label: string; controller: ReconnectController; approve?: string; hostKeyB64?: string }

export type ReconnectManager = {
  /** Reload the paired records: start a controller for each new one, stop those whose record is gone. */
  refresh(): Promise<void>
  /** Stop reconnecting to one Mac, drop its row at once, and resolve once its dial in flight has settled
   * (its record is removed by `forgetPairing`). */
  forget(conn: string): Promise<void>
  rows(): MacRow[]
  subscribe(listener: () => void): () => void
  appState(value: string): void
  dispose(): Promise<void>
}

const labelOf = (record: Paired) => `Mac ${record.host?.relayHostId.slice(0, 6) ?? '??????'}`

/** One controller per paired record, and the foreground service that follows all of them. */
export function createReconnectManager(deps: ManagerDeps): ReconnectManager {
  const macs = new Map<string, MacRow>()
  const listeners = new Set<() => void>()
  let disposed = false
  let refreshing: Promise<void> = Promise.resolve()

  const notify = () => { for (const listener of [...listeners]) listener() }
  const tellService = () => { void deps.service.update([...macs.values()].map(mac => mac.controller.state.kind)) }

  async function load() {
    if (disposed) return
    let records: Paired[]
    try { records = await deps.loadRecords() } catch { return }
    if (disposed) return
    const wanted = new Map(records.flatMap(record => (record.conn ? [[record.conn, record] as const] : [])))
    for (const [conn, mac] of macs) {
      if (wanted.has(conn)) continue
      macs.delete(conn)
      mac.controller.stop()
    }
    for (const [conn, record] of wanted) {
      if (macs.has(conn)) continue
      const label = labelOf(record)
      const controller = deps.createController(record, {
        onState: () => { tellService(); notify() },
        onEvent: event => deps.onEvent?.(label, event),
      })
      macs.set(conn, { conn, label, controller, approve: record.approve, hostKeyB64: record.host?.hostKeyB64 })
      controller.start()
    }
    tellService()
    notify()
  }

  return {
    // Refreshes run one at a time so two loads never create the same controller twice.
    refresh() { return (refreshing = refreshing.then(load)) },
    // Runs in the refresh chain, so a load in flight cannot put the controller back afterwards.
    forget(conn) {
      return (refreshing = refreshing.then(async () => {
        const mac = macs.get(conn)
        if (!mac) return
        macs.delete(conn)
        tellService()
        notify()
        await mac.controller.stop() // resolves once a dial in flight has settled
      }))
    },
    rows: () => [...macs.values()],
    subscribe(listener) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    appState(value) { for (const mac of macs.values()) mac.controller.appState(value) },
    async dispose() {
      disposed = true
      for (const mac of macs.values()) mac.controller.stop()
      macs.clear()
      notify()
      await deps.service.dispose()
    },
  }
}
