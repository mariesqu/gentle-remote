// Glue between the controllers and the Android foreground service that keeps the relay connection
// alive while the phone is locked. Pure: the native calls and the permission request are injected.

export const SERVICE_TITLE = 'Gentle Mobile'
export const CONNECTED_TEXT = 'Connected to your Mac'
export const RECONNECTING_TEXT = 'Reconnecting to your Mac'

export type ConnectionServiceDeps = {
  /** Start the service (`startForegroundService`). Android refuses this from the background. */
  start(title: string, text: string): void
  /** Change the text of the running notification without starting anything. False when the service
   * is not running, so the caller falls back to `start`. */
  update(text: string): boolean
  /** Whether the native service is running now (it can end without JS: the system, a swipe-away). */
  isRunning(): boolean
  stop(): void
  /** Ask for the notification permission (Android 13+). The result is ignored: the service runs without it. */
  requestPermission?(): Promise<unknown>
  log?(message: string): void
  now?(): number
}

/** `startForegroundService` returns before the service exists; Android gives it about 10 s to call
 * `startForeground`. A start that is not running after this long is treated as failed. */
const PENDING_MS = 10_000

export type ConnectionService = {
  /** The state kinds of every controller. The service runs while any is connecting, backing off or ready. */
  update(kinds: readonly string[]): Promise<void>
  /** Bring the native service in line with what is wanted (call when the app becomes active): a service
   * that ended is started again, a stray one is stopped. */
  reconcile(): Promise<void>
  dispose(): Promise<void>
}

const LIVE = new Set(['connecting', 'backoff', 'ready'])

export function createConnectionService(deps: ConnectionServiceDeps): ConnectionService {
  let desired: string | null = null
  let applied: string | null = null
  let asked = false
  // When the last `start` was sent and native has not yet reported running. Native creates the service
  // later, so `isRunning` is false in between: a stop must still be sent then, or the start request
  // outlives the wish and leaves a service with nothing behind it.
  let pendingAt: number | null = null
  let chain: Promise<void> = Promise.resolve()
  const now = () => (deps.now ? deps.now() : Date.now())

  // A failing sink must never break the queue.
  const log = (message: string) => { try { deps.log?.(message) } catch { /* ignore */ } }
  const running = (): boolean | null => { try { return deps.isRunning() } catch { return null } }

  // The service starts while any controller is live (not only when ready): Android refuses to start a
  // foreground service from the background, so it must already run when a later reconnect succeeds.
  // After that only the notification text changes (`update`), never a second start. Every pass first
  // compares JS's idea with the native flag, so a service that ended by itself is noticed.
  async function apply() {
    if (desired !== null && !asked) {
      asked = true
      try { await deps.requestPermission?.() } catch { /* the service runs without the permission */ }
    }
    // The wanted state may have changed while the permission was pending.
    const want = desired
    const isRunning = running()
    if (isRunning === true) pendingAt = null
    const pending = pendingAt !== null && now() - pendingAt < PENDING_MS
    if (isRunning === false && !pending) { applied = null; pendingAt = null }
    if (want === null) {
      if (applied === null && isRunning !== true && !pending) return
      try { deps.stop(); applied = null; pendingAt = null } catch { log('connection service: stop failed') }
      return
    }
    if (want === applied) return
    try {
      if (applied !== null) {
        let updated = false
        try { updated = deps.update(want) } catch { /* fall back to a start */ }
        if (updated) { applied = want; return }
      }
      deps.start(SERVICE_TITLE, want)
      applied = want
      pendingAt = now()
    } catch { log('connection service: start failed') }
  }
  // Each link catches, so one failure never leaves every later update rejected.
  const queue = () => (chain = chain.then(apply).catch(() => undefined))

  return {
    update(kinds) {
      const live = kinds.filter(kind => LIVE.has(kind))
      desired = live.length === 0 ? null : live.includes('ready') ? CONNECTED_TEXT : RECONNECTING_TEXT
      return queue()
    },
    reconcile: queue,
    dispose() {
      desired = null
      return queue()
    },
  }
}
