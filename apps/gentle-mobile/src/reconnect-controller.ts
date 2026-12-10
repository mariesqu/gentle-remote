import { setTimer } from './native-timers'
import type { PairedRecord } from './pairing-registration'
import type { PushFrame, Reconnected, SessionList } from './reconnect'
import type { SessionHead, SessionOptions, SessionResult } from './reconnect-session'

// Pure state machine: no React Native, timers are `setTimer` (native-timers.ts: they also fire on the
// foreground service's ticks, so they run with the phone locked), and every side effect
// (`reconnect`, `clearRevoked`, `confirmPin`, the lock check) is injected, so it runs under node:test.

const BASE_MS = 1000
const MAX_MS = 30_000
/** A connection that stayed ready this long counts as healthy: the next loss starts the backoff over. */
const UP_RESET_MS = 30_000
/** Back from the background after this long, the socket may be half-open (frozen process): dial afresh. */
const REDIAL_AFTER_AWAY_MS = 30_000
/** An AppState trigger never starts a dial sooner than this after the previous dial. */
const MIN_DIAL_GAP_MS = 2000
/** `relay_refused` is retried this many times; the next refusal means the credential is gone. */
const MAX_REFUSAL_RETRIES = 3
/** One dial (handshake, device proof and the first pin check) may take this long, then it counts as a
 * timeout and the backoff goes on. The transport has its own shorter deadlines; this is the backstop. */
export const DIAL_DEADLINE_MS = 45_000
const PAIR_AGAIN = 'This phone must be paired again with the Mac.'

export type Session = SessionList['sessions'][number]
export type StopReason =
  | { kind: 'revoked'; message: string }
  | { kind: 'trust_list_changed'; code: string }
  | { kind: 'needs_confirmation'; head: SessionHead; result: Extract<SessionResult, { kind: 'needs_confirmation' }> }
  | { kind: 'repair_needed'; message: string }
export type ControllerState =
  | { kind: 'idle' }
  | { kind: 'connecting'; attempt: number }
  | { kind: 'backoff'; attempt: number; delayMs: number; nextAt: number }
  | { kind: 'ready'; sessions: Session[]; unavailable?: boolean }
  | { kind: 'stopped'; reason: StopReason }
/** `reset`: a new attempt begins; drop every view of the previous connection. `push`: a host frame of
 * generation `gen` (frames of an older generation are never emitted). `log`: one line, never any
 * frame content, key, token or error text. */
export type ControllerEvent =
  | { type: 'reset'; gen: number }
  | { type: 'push'; gen: number; frame: PushFrame }
  | { type: 'log'; message: string }

export type ControllerDeps = {
  record: Pick<PairedRecord, 'conn' | 'host' | 'head' | 'state'>
  reconnect: (record: ControllerDeps['record'], options: SessionOptions) => Promise<SessionResult>
  clearRevoked: (conn: string) => Promise<boolean>
  confirmPin: (conn: string, result: Extract<SessionResult, { kind: 'needs_confirmation' }>, digest: string) => Promise<SessionHead>
  /** Keyguard state at the moment the reconnect authenticated; null or a throw logs `unknown`. */
  isLocked?: () => Promise<boolean | null> | boolean | null
  /** Whether the foreground connection service is running. After a long absence a running service has kept
   * the app alive, so unlock probes the connection; without it (or when it was not running) unlock redials. */
  isServiceRunning?: () => Promise<boolean> | boolean
  /** `AppState.currentState` when the controller is created, so the detail line never says `unknown`. */
  initialAppState?: string
  random?: () => number
  now?: () => number
  onState?: (state: ControllerState) => void
  onEvent?: (event: ControllerEvent) => void
}

export type ReconnectController = {
  readonly state: ControllerState
  readonly followed: string | null
  /** Idle only: begin dialling. */
  start(): void
  /** Cancel timers, abort and close the connection and go idle. A dial in flight is aborted, and closed when it
   * finishes; the promise resolves once that dial has settled (immediately when none is in flight), so the
   * caller knows nothing more of this controller will touch storage. */
  stop(): Promise<void>
  /** `AppState` value: 'active' or 'background' (anything else is ignored). */
  appState(value: string): void
  /** Follow one session (null: none). Applied now when ready, and again after every reconnect. */
  follow(sessionId: string | null): Promise<void>
  refreshSessions(): Promise<void>
  /** Send a signed `permission.respond` on the live connection. Rejects with code `closed` when not connected
   * (the caller retries the same request once the controller is ready again); a host refusal rejects as
   * `host_error`, and a transport failure also drops the connection, so the controller redials. */
  respond(params: object): Promise<{ status: string }>
  /** Send a signed `session.prompt` on the live connection; failures as for `respond`. */
  prompt(params: object): Promise<{ status: string }>
  /** Revoked: clear the mark and dial once. False when not revoked or the mark could not be cleared. */
  tryAgain(): Promise<boolean>
  /** Needs confirmation: pin the digest the owner compared, then dial. False when refused (still stopped). */
  confirm(digest: string): Promise<boolean>
}

type Attempt = {
  gen: number; conn: Reconnected | null; upAt: number | null; done: boolean; dialing: boolean
  /** Cancels the overall dial deadline. */
  cancelDeadline?: () => void
  /** Aborted when the dial deadline passes, so the transport closes the socket instead of leaving it running. */
  abort: AbortController
  /** Settles when `deps.reconnect` has returned or thrown (never rejects). */
  dialDone?: Promise<void>
}

// Only fixed words reach the log: an error's own text could carry anything.
function codeOf(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code
  return typeof code === 'string' && /^[A-Za-z_]{1,40}$/.test(code) ? code : 'unexpected'
}
/** The relay's close code (`4404`) of a `host_offline` or coded `relay_refused` error, else ''. */
function relayCodeOf(error: unknown): string {
  const detail = (error as { detail?: unknown } | null)?.detail
  return typeof detail === 'string' && /^4\d{3}$/.test(detail) ? ` ${detail}` : ''
}
function detailOf(error: unknown): string {
  const detail = (error as { detail?: unknown } | null)?.detail
  return typeof detail === 'string' && /^[a-z_]{1,32}$/.test(detail) ? detail : 'error'
}

export function createReconnectController(deps: ControllerDeps): ReconnectController {
  const random = deps.random ?? Math.random
  const now = deps.now ?? (() => Date.now())
  let state: ControllerState = { kind: 'idle' }
  let gen = 0
  let live: Attempt | null = null
  let timer: (() => void) | undefined
  let failures = 0
  let refusals = 0
  let followed: string | null = null
  let appStateNow = deps.initialAppState ?? 'unknown'
  let backgroundedAt: number | null = null
  let lastDialAt = -Infinity

  const setState = (next: ControllerState) => { state = next; deps.onState?.(next) }
  const log = (message: string) => deps.onEvent?.({ type: 'log', message })
  const active = (a: Attempt) => a.gen === gen && !a.done
  const clearTimer = () => { timer?.(); timer = undefined }

  function backoff() {
    const base = Math.min(MAX_MS, BASE_MS * 2 ** Math.min(failures, 20))
    const delayMs = Math.min(MAX_MS, Math.round(base * (0.8 + 0.4 * random())))
    const attempt = failures + 1
    failures++
    clearTimer()
    setState({ kind: 'backoff', attempt, delayMs, nextAt: now() + delayMs })
    timer = setTimer(() => { timer = undefined; dial() }, delayMs)
  }

  function halt(reason: StopReason) {
    clearTimer()
    setState({ kind: 'stopped', reason })
  }

  /** The connection ended or failed after it was handed out: release it and back off. */
  function drop(a: Attempt, error: unknown) {
    if (!active(a)) return
    a.done = true
    a.conn?.close()
    if (a.upAt !== null && now() - a.upAt >= UP_RESET_MS) failures = 0
    log(`reconnect: connection lost (${codeOf(error)})`)
    backoff()
  }

  /** A request failed on a live connection: the host's own refusal is logged, anything else drops it. */
  function requestFailed(a: Attempt, error: unknown, what: string) {
    if (codeOf(error) === 'host_error') log(`reconnect: ${what} refused (${detailOf(error)})`)
    else drop(a, error)
  }

  function dial() {
    clearTimer()
    const a: Attempt = { gen: ++gen, conn: null, upAt: null, done: false, dialing: true, abort: new AbortController() }
    live = a
    lastDialAt = now()
    setState({ kind: 'connecting', attempt: failures + 1 })
    deps.onEvent?.({ type: 'reset', gen: a.gen })
    // Seen in logcat while the phone is locked, this line at the backoff delays shows the JS timers run.
    log(`reconnect: dial attempt=${failures + 1}`)
    // A dial can never hang: past the deadline it fails as a timeout and a late result is dropped.
    // The abort closes its socket (and frees the per-record dial queue the hung dial would block).
    a.cancelDeadline = setTimer(() => {
      if (!active(a) || !a.dialing) return
      failed(a, { code: 'timeout' })
      a.abort.abort()
    }, DIAL_DEADLINE_MS)
    void run(a)
  }

  async function run(a: Attempt) {
    let result: SessionResult
    try {
      const call = deps.reconnect(deps.record, {
        signal: a.abort.signal,
        // A close while the dial is still running is that dial's own failure, not a second event.
        onClose: reason => { if (active(a) && !a.dialing) drop(a, reason) },
        onPush: frame => { if (active(a)) deps.onEvent?.({ type: 'push', gen: a.gen, frame }) },
      })
      a.dialDone = call.then(() => {}, () => {})
      result = await call
    } catch (error) {
      a.dialing = false
      a.cancelDeadline?.()
      if (active(a)) failed(a, error)
      return
    }
    a.dialing = false
    a.cancelDeadline?.()
    if (!active(a)) {
      if (result.kind === 'ready') result.conn.close()
      return
    }
    switch (result.kind) {
      case 'ready': return ready(a, result.conn)
      case 'retry':
        a.done = true
        log(`reconnect: retry (${result.why})`)
        return backoff()
      case 'revoked':
        a.done = true
        return halt({ kind: 'revoked', message: result.message })
      case 'trust_list_changed':
        a.done = true
        return halt({ kind: 'trust_list_changed', code: String(result.code) })
      case 'needs_confirmation':
        a.done = true
        return halt({ kind: 'needs_confirmation', head: result.head, result })
    }
  }

  function failed(a: Attempt, error: unknown) {
    a.done = true
    const code = codeOf(error)
    if (code === 'repair_needed') return halt({ kind: 'repair_needed', message: PAIR_AGAIN })
    refusals = code === 'relay_refused' ? refusals + 1 : 0
    if (refusals > MAX_REFUSAL_RETRIES) return halt({ kind: 'repair_needed', message: PAIR_AGAIN })
    log(`reconnect: dial failed (${code}${code === 'host_offline' || code === 'relay_refused' ? relayCodeOf(error) : ''})`)
    backoff()
  }

  async function ready(a: Attempt, conn: Reconnected) {
    a.conn = conn
    a.upAt = now()
    refusals = 0
    let locked = 'unknown'
    try {
      const value = await deps.isLocked?.()
      if (typeof value === 'boolean') locked = String(value)
    } catch { /* unknown */ }
    if (!active(a)) return
    log(`reconnect: authenticated locked=${locked}`)
    log(`reconnect: detail appState=${appStateNow} attempt=${failures + 1}`)
    let list: SessionList
    try { list = await conn.sessionList() } catch (error) { return drop(a, error) }
    if (!active(a)) return
    setState({ kind: 'ready', sessions: list.sessions, ...(list.unavailable && { unavailable: true }) })
    await subscribeFollowed(a, list.sessions)
  }

  // No `since`: the host answers with a fresh `session.resync`, so nothing from before the reconnect is trusted.
  async function subscribeFollowed(a: Attempt, sessions: Session[]) {
    const id = followed
    if (id === null || !a.conn) return
    if (!sessions.some(s => s.id === id)) {
      followed = null
      log('reconnect: followed session gone')
      return
    }
    try { await a.conn.subscribe(id) } catch (error) { requestFailed(a, error, 'subscribe') }
  }

  async function follow(id: string | null) {
    const previous = followed
    followed = id
    const a = live
    if (!a || !active(a) || !a.conn || state.kind !== 'ready') return
    if (previous !== null && previous !== id) {
      try {
        await a.conn.unsubscribe(previous)
      } catch (error) {
        // The host drops a subscription when it sends session.ended, so not_found means already unsubscribed.
        const gone = codeOf(error) === 'host_error' && detailOf(error) === 'not_found'
        if (!gone) return requestFailed(a, error, 'unsubscribe')
      }
    }
    if (id !== null && active(a) && state.kind === 'ready') await subscribeFollowed(a, state.sessions)
  }

  async function refreshSessions() {
    const a = live
    if (!a || !active(a) || !a.conn || state.kind !== 'ready') return
    let list: SessionList
    try { list = await a.conn.sessionList() } catch (error) { return requestFailed(a, error, 'session list') }
    if (active(a)) setState({ kind: 'ready', sessions: list.sessions, ...(list.unavailable && { unavailable: true }) })
  }

  async function respond(params: object): Promise<{ status: string }> {
    const a = live
    if (!a || !active(a) || !a.conn || state.kind !== 'ready') throw Object.assign(new Error('Not connected'), { code: 'closed' })
    try { return await a.conn.respond(params) } catch (error) {
      requestFailed(a, error, 'respond')
      throw error
    }
  }

  async function prompt(params: object): Promise<{ status: string }> {
    const a = live
    if (!a || !active(a) || !a.conn || state.kind !== 'ready') throw Object.assign(new Error('Not connected'), { code: 'closed' })
    try { return await a.conn.prompt(params) } catch (error) {
      requestFailed(a, error, 'prompt')
      throw error
    }
  }

  async function serviceRunning(): Promise<boolean> {
    try { return (await deps.isServiceRunning?.()) === true } catch { return false }
  }

  function appState(value: string) {
    appStateNow = value
    if (value === 'background') {
      backgroundedAt ??= now()
      log('reconnect: appState=background')
      return
    }
    if (value !== 'active') return
    const wasAway = backgroundedAt !== null
    const away = backgroundedAt === null ? 0 : now() - backgroundedAt
    backgroundedAt = null
    log(`reconnect: appState=active away=${Math.round(away / 1000)}s`)
    const a = live
    if (state.kind === 'backoff') {
      if (now() - lastDialAt >= MIN_DIAL_GAP_MS) dial()
    } else if (wasAway && state.kind === 'ready' && a && active(a) && a.conn) {
      const conn = a.conn
      const probe = () => conn.hostInfo().then(() => undefined, error => drop(a, error))
      if (away >= REDIAL_AFTER_AWAY_MS) {
        void serviceRunning().then(async running => {
          if (!active(a)) return
          if (running) {
            // Sessions may have started or ended while away: a surviving connection needs a fresh list.
            await probe()
            return refreshSessions()
          }
          a.done = true
          conn.close()
          failures = 0
          dial()
        })
      } else void probe()
    }
  }

  return {
    get state() { return state },
    get followed() { return followed },
    start() {
      if (state.kind !== 'idle') return
      failures = 0
      refusals = 0
      dial()
    },
    stop() {
      gen++
      clearTimer()
      const stopped = live
      if (stopped) { stopped.done = true; stopped.cancelDeadline?.(); stopped.abort.abort(); stopped.conn?.close(); live = null }
      setState({ kind: 'idle' })
      return stopped?.dialDone ?? Promise.resolve()
    },
    appState,
    follow,
    refreshSessions,
    respond,
    prompt,
    async tryAgain() {
      const conn = deps.record.conn
      if (!conn || state.kind !== 'stopped' || state.reason.kind !== 'revoked') return false
      const cleared = await deps.clearRevoked(conn).catch(() => false)
      if (!cleared || state.kind !== 'stopped') return false
      failures = 0
      refusals = 0
      dial()
      return true
    },
    async confirm(digest: string) {
      const conn = deps.record.conn
      if (!conn || state.kind !== 'stopped' || state.reason.kind !== 'needs_confirmation') return false
      try { await deps.confirmPin(conn, state.reason.result, digest) } catch (error) {
        log(`reconnect: confirmation refused (${codeOf(error)})`)
        return false
      }
      if (state.kind !== 'stopped') return false
      failures = 0
      refusals = 0
      dial()
      return true
    },
  }
}
