// Timers that still run with the screen off. React Native fires JS `setTimeout`s from a Choreographer
// frame callback, and the display sends no frames while the phone is locked, so a plain timer set before
// the lock does not fire until unlock (the A22 run: 13 minutes of silence). The native `ConnectionService`
// sends a tick about once a second from a plain Handler thread, which needs no display. A timer here is
// due at an absolute time on a monotonic clock (`performance.now()`, which a wall-clock change from the
// network or the user does not move) and is fired by whichever comes first: the normal JS timeout, or a
// tick that finds it due. It fires once.

/** A monotonic millisecond clock: `performance.now()` (React Native's Hermes provides it), else the wall
 * clock. Read from the global at call time. */
export function monotonicNow(): number {
  const clock = (globalThis as { performance?: { now?: () => number } }).performance
  return typeof clock?.now === 'function' ? clock.now() : Date.now()
}

export type TimerHost = {
  now(): number
  setTimeout(fn: () => void, ms: number): unknown
  clearTimeout(handle: unknown): void
  /** Subscribe to native ticks; returns the unsubscribe. */
  onTick(listener: () => void): () => void
}

export type Timers = {
  /** Run `fn` once after `ms`; the returned function cancels it (and is safe to call again). */
  setTimer(fn: () => void, ms: number): () => void
}

type Entry = { due: number; seq: number; fire(): void }

export function createTimers(host: TimerHost): Timers {
  const pending = new Set<Entry>()
  let unsubscribe: (() => void) | null = null
  let seq = 0

  function onTick() {
    const now = host.now()
    const due = [...pending].filter(entry => entry.due <= now).sort((a, b) => a.due - b.due || a.seq - b.seq)
    for (const entry of due) {
      // A callback may have cancelled a later one.
      if (!pending.has(entry)) continue
      try { entry.fire() } catch { /* one failing callback must not stop the other due timers */ }
    }
  }
  // Listen only while something is waiting.
  const release = (entry: Entry) => {
    pending.delete(entry)
    if (pending.size === 0 && unsubscribe) { const stop = unsubscribe; unsubscribe = null; stop() }
  }

  return {
    setTimer(fn, ms) {
      const delay = Math.max(0, ms)
      let handle: unknown
      const entry: Entry = {
        due: host.now() + delay, seq: seq++,
        fire() { release(entry); host.clearTimeout(handle); fn() },
      }
      pending.add(entry)
      unsubscribe ??= host.onTick(onTick)
      // The JS path is not gated on the clock: it fires when React Native says the delay has passed.
      handle = host.setTimeout(() => { if (pending.has(entry)) entry.fire() }, delay)
      return () => {
        if (!pending.has(entry)) return
        release(entry)
        host.clearTimeout(handle)
      }
    },
  }
}

const listeners = new Set<() => void>()

/** The native tick source: reconnect-wiring forwards the module's `onConnectionTick` event here. */
export function emitNativeTick(): void {
  for (const listener of [...listeners]) {
    try { listener() } catch { /* a listener failure must not break the tick */ }
  }
}

// The globals are read at call time, so a test (or a polyfill) that replaces them is honoured.
const defaults = createTimers({
  now: monotonicNow,
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: handle => clearTimeout(handle as ReturnType<typeof setTimeout>),
  onTick: listener => { listeners.add(listener); return () => { listeners.delete(listener) } },
})

export const setTimer = defaults.setTimer

export type TickWatchDeps = {
  now(): number
  /** Whether the native service is reported running. */
  isRunning(): boolean
  log(message: string): void
  /** No tick for longer than this while running is reported (default 5 s). */
  staleMs?: number
}

/** Notices a service that runs but whose ticks do not arrive (the module lost its tick sink, an event the
 * JS side did not get): `check()` on a JS timer logs once, `tick()` re-arms. It never throws. */
export function createTickWatch(deps: TickWatchDeps): { tick(): void; check(): void } {
  const staleMs = deps.staleMs ?? 5000
  let last = deps.now()
  let warned = false
  return {
    tick() { last = deps.now(); warned = false },
    check() {
      try {
        const now = deps.now()
        // A service that is not running has no ticks to miss: the window starts when it does.
        if (!deps.isRunning()) { last = now; return }
        if (warned || now - last <= staleMs) return
        warned = true
        deps.log(`connection service: no tick for ${Math.round((now - last) / 1000)} s while running`)
      } catch { /* a failing probe or sink must not break the caller */ }
    },
  }
}
