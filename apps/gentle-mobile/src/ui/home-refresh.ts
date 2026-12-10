// Keeps the home list current: while the home screen is visible and the app is in the foreground, every
// Mac that is connected gets `refreshSessions()` now and then (the host's list changes when a session
// starts, ends or changes state, and nothing pushes that). Pure scheduling: the timer is injected.

export const HOME_REFRESH_MS = 10_000

export type RefreshTarget = { conn: string; ready(): boolean; refresh(): Promise<unknown> }
export type RefreshDeps = {
  targets: () => RefreshTarget[]
  setEvery?: (fn: () => void, ms: number) => unknown
  clearEvery?: (handle: unknown) => void
  everyMs?: number
}

/** React Native's AppState value for "the app is on screen". */
export const isForeground = (state: string) => state === 'active'

export function createHomeRefresh(deps: RefreshDeps) {
  const setEvery = deps.setEvery ?? ((fn, ms) => setInterval(fn, ms))
  const clearEvery = deps.clearEvery ?? ((handle: unknown) => clearInterval(handle as ReturnType<typeof setInterval>))
  const everyMs = deps.everyMs ?? HOME_REFRESH_MS
  const inFlight = new Set<string>()
  let visible = false
  let foreground = true
  let disposed = false
  let handle: unknown

  function tick() {
    for (const target of deps.targets()) {
      if (!target.ready() || inFlight.has(target.conn)) continue
      inFlight.add(target.conn)
      void (async () => { await target.refresh() })().catch(() => undefined).finally(() => inFlight.delete(target.conn))
    }
  }

  // Running means: home visible, app in the foreground. Becoming running refreshes at once.
  function update() {
    const running = visible && foreground && !disposed
    if (running && handle === undefined) {
      tick()
      handle = setEvery(tick, everyMs)
    } else if (!running && handle !== undefined) {
      clearEvery(handle)
      handle = undefined
    }
  }

  return {
    setVisible(value: boolean) { visible = value; update() },
    setForeground(value: boolean) { foreground = value; update() },
    dispose() { disposed = true; update() },
  }
}
