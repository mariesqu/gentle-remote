// Glue between the controllers and the Android foreground service that keeps the relay connection
// alive while the phone is locked. Pure: the native calls and the permission request are injected.

export const SERVICE_TITLE = 'Gentle Mobile'
export const CONNECTED_TEXT = 'Connected to your Mac'
export const RECONNECTING_TEXT = 'Reconnecting to your Mac'

export type ConnectionServiceDeps = {
  /** Start the service, or update its notification when it already runs. */
  start(title: string, text: string): void
  stop(): void
  /** Ask for the notification permission (Android 13+). The result is ignored: the service runs without it. */
  requestPermission?(): Promise<unknown>
  log?(message: string): void
}

export type ConnectionService = {
  /** The state kinds of every controller. The service runs while any is connecting, backing off or ready. */
  update(kinds: readonly string[]): Promise<void>
  dispose(): Promise<void>
}

const LIVE = new Set(['connecting', 'backoff', 'ready'])

export function createConnectionService(deps: ConnectionServiceDeps): ConnectionService {
  let desired: string | null = null
  let applied: string | null = null
  let asked = false
  let chain: Promise<void> = Promise.resolve()

  // The service starts while any controller is live (not only when ready): Android refuses to start a
  // foreground service from the background, so it must already run when a later reconnect succeeds.
  // The text says which one it is.
  async function apply() {
    if (desired === applied) return
    if (desired !== null && !asked) {
      asked = true
      await Promise.resolve(deps.requestPermission?.()).catch(() => undefined)
    }
    // The wanted state may have changed while the permission was pending.
    const want = desired
    if (want === applied) return
    if (want === null) {
      try { deps.stop(); applied = null } catch { deps.log?.('connection service: stop failed') }
      return
    }
    try { deps.start(SERVICE_TITLE, want); applied = want } catch { deps.log?.('connection service: start failed') }
  }
  const queue = () => (chain = chain.then(apply))

  return {
    update(kinds) {
      const live = kinds.filter(kind => LIVE.has(kind))
      desired = live.length === 0 ? null : live.includes('ready') ? CONNECTED_TEXT : RECONNECTING_TEXT
      return queue()
    },
    dispose() {
      desired = null
      return queue()
    },
  }
}
