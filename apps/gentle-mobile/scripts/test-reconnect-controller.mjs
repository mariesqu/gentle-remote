import assert from 'node:assert/strict'
import { afterEach, beforeEach, test, mock } from 'node:test'
import './mobile-test-hooks.mjs' // resolves the extension-less imports between the sources

const { createReconnectController, DIAL_DEADLINE_MS } = await import('../src/reconnect-controller.ts')
const { emitNativeTick } = await import('../src/native-timers.ts')

const ALIAS = 'gr-conn-' + '1'.repeat(32)
const RECORD = { conn: ALIAS, state: 'activated' }
const DIGEST = 'ab'.repeat(32)
const HEAD = { counter: 3, digest: DIGEST }
const S1 = { id: 's1', title_or_folder: 'one', cwd_display: null, state: 'idle', last_activity_ms: null, pending_approvals: 0 }
const S2 = { ...S1, id: 's2', title_or_folder: 'two' }

// The controller reads errors by `code` and `detail` only, so a fake keeps this test free of the transport.
class FakeError extends Error {
  constructor(code, detail) { super('fake ' + code); this.code = code; this.detail = detail }
}
const thrown = (code, detail) => () => { throw new FakeError(code, detail) }

function makeConn(options = {}) {
  const conn = {
    closes: 0, infos: 0, lists: 0, subscribes: [], unsubscribes: [], ops: [],
    close() { conn.closes++ },
    async sessionList() {
      conn.lists++; conn.ops.push('list')
      if (options.listError) throw options.listError
      return { sessions: options.sessions ?? [S1, S2] }
    },
    async subscribe(...args) {
      conn.subscribes.push(args); conn.ops.push('subscribe')
      if (options.subscribeError) throw options.subscribeError
      return { subscribed: true, epoch: 'e', revision: 1 }
    },
    async unsubscribe(id) {
      conn.unsubscribes.push(id); conn.ops.push('unsubscribe')
      if (options.unsubscribeError) throw options.unsubscribeError
    },
    async hostInfo() { conn.infos++; if (options.infoError) throw options.infoError; return {} },
  }
  return conn
}
const ready = conn => ({ kind: 'ready', conn, head: HEAD, pinned: 'kept', promoted: false })
const retry = () => ({ kind: 'retry', why: 'transient' })
const settle = () => new Promise(resolve => setImmediate(resolve))
const advance = async ms => { mock.timers.tick(ms); await settle() }

/** A controller over a scripted `reconnect`: each dial takes the next entry (a result, or a function that
 * returns or throws one, or a promise). */
function rig(overrides = {}) {
  const r = { script: [], calls: [], events: [], states: [], clears: [], confirms: [] }
  r.deps = {
    record: RECORD,
    reconnect: async (record, opts) => {
      r.calls.push({ record, opts, resets: r.events.filter(e => e.type === 'reset').length })
      const next = r.script.shift()
      if (next === undefined) throw new Error('no script entry')
      return typeof next === 'function' ? next(opts) : next
    },
    clearRevoked: async conn => { r.clears.push(conn); return r.clearResult ?? true },
    confirmPin: async (conn, result, digest) => {
      r.confirms.push([conn, result, digest])
      if (r.confirmError) throw r.confirmError
      return HEAD
    },
    isLocked: async () => true,
    random: () => 0.5,
    onState: s => r.states.push(s),
    onEvent: e => r.events.push(e),
    ...overrides,
  }
  r.c = createReconnectController(r.deps)
  rigs.push(r)
  r.logs = () => r.events.filter(e => e.type === 'log').map(e => e.message)
  r.resets = () => r.events.filter(e => e.type === 'reset')
  r.delays = () => r.states.filter(s => s.kind === 'backoff').map(s => s.delayMs)
  return r
}
function deferred() {
  let resolve, reject
  const promise = new Promise((a, b) => { resolve = a; reject = b })
  return { promise, resolve, reject }
}

// native-timers compares due times on `performance.now()`; here it follows the mocked Date, so ticking the
// mock clock moves it.
const realPerformance = Object.getOwnPropertyDescriptor(globalThis, 'performance')
beforeEach(() => {
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 })
  Object.defineProperty(globalThis, 'performance', { value: { now: () => Date.now() }, configurable: true, writable: true })
})
// Stop every controller first: its pending timers live in the shared native-timers registry, and a native
// tick in a later test would otherwise fire them and clear unrelated mock timers by id.
afterEach(() => {
  for (const r of rigs.splice(0)) r.c.stop()
  mock.timers.reset()
  Object.defineProperty(globalThis, 'performance', realPerformance)
})
const rigs = []

test('ready: resets, lists the sessions and logs the authenticated line with the lock state', async () => {
  const r = rig()
  const conn = makeConn()
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'ready')
  assert.deepEqual(r.c.state.sessions, [S1, S2])
  assert.equal(r.calls.length, 1)
  assert.equal(r.calls[0].resets, 1, 'a reset is emitted before the dial')
  assert.ok(r.logs().includes('reconnect: authenticated locked=true'))
  assert.deepEqual(r.states.map(s => s.kind), ['connecting', 'ready'])
})

test('the lock state is false, or unknown when it cannot be read', async () => {
  for (const [isLocked, word] of [[async () => false, 'false'], [undefined, 'unknown'], [async () => { throw new Error('x') }, 'unknown'], [async () => null, 'unknown']]) {
    const r = rig({ isLocked })
    r.script.push(ready(makeConn()))
    r.c.start()
    await settle()
    assert.ok(r.logs().includes(`reconnect: authenticated locked=${word}`), word)
    assert.equal(r.c.state.kind, 'ready')
  }
})

test('retry results back off and dial again (transient and head_changed)', async () => {
  const r = rig()
  r.script.push(retry(), { kind: 'retry', why: 'head_changed' }, ready(makeConn()))
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'backoff')
  assert.equal(r.c.state.delayMs, 1000)
  await advance(999)
  assert.equal(r.calls.length, 1, 'not before the delay')
  await advance(1)
  assert.equal(r.calls.length, 2)
  assert.equal(r.c.state.delayMs, 2000)
  await advance(2000)
  assert.equal(r.calls.length, 3)
  assert.equal(r.c.state.kind, 'ready')
})

test('backoff doubles from 1 s to 30 s and stays there', async () => {
  const r = rig()
  for (let i = 0; i < 8; i++) r.script.push(retry())
  r.c.start()
  await settle()
  for (const d of [1000, 2000, 4000, 8000, 16000, 30000, 30000]) await advance(d)
  assert.deepEqual(r.delays(), [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000])
})

test('jitter is plus or minus 20 percent and never passes 30 s', async () => {
  for (const [random, expected] of [[0, 800], [1, 1200]]) {
    const r = rig({ random: () => random })
    r.script.push(retry())
    r.c.start()
    await settle()
    assert.equal(r.c.state.delayMs, expected)
  }
  const r = rig({ random: () => 1 })
  for (let i = 0; i < 9; i++) r.script.push(retry())
  r.c.start()
  await settle()
  for (let i = 0; i < 8; i++) await advance(r.c.state.delayMs)
  assert.ok(r.delays().every(d => d <= 30000))
  assert.equal(r.c.state.delayMs, 30000)
})

test('the backoff resets after 30 s up, and not after a shorter time', async () => {
  for (const [upMs, expected] of [[30_000, 1000], [29_999, 8000], [5_000, 8000]]) {
    const r = rig()
    r.script.push(retry(), retry(), retry(), ready(makeConn()), ready(makeConn()))
    r.c.start()
    await settle()
    await advance(1000); await advance(2000); await advance(4000)
    assert.equal(r.c.state.kind, 'ready')
    await advance(upMs)
    r.calls[3].opts.onClose(new FakeError('closed'))
    await settle()
    assert.equal(r.c.state.kind, 'backoff')
    assert.equal(r.c.state.delayMs, expected, `up ${upMs}`)
  }
})

test('trust_list_changed stops with the code and never dials again', async () => {
  const r = rig()
  r.script.push({ kind: 'trust_list_changed', code: 'PinNotExtended' })
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'stopped')
  assert.deepEqual(r.c.state.reason, { kind: 'trust_list_changed', code: 'PinNotExtended' })
  await advance(120_000)
  r.c.appState('active')
  r.c.start()
  await settle()
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'stopped')
})

test('revoked stops; tryAgain clears the mark and dials once', async () => {
  const r = rig()
  r.script.push({ kind: 'revoked', message: 'gone' }, ready(makeConn()))
  r.c.start()
  await settle()
  assert.deepEqual(r.c.state, { kind: 'stopped', reason: { kind: 'revoked', message: 'gone' } })
  await advance(120_000)
  assert.equal(r.calls.length, 1)
  assert.equal(await r.c.tryAgain(), true)
  await settle()
  assert.deepEqual(r.clears, [ALIAS])
  assert.equal(r.calls.length, 2)
  assert.equal(r.c.state.kind, 'ready')
})

test('tryAgain does nothing unless the controller stopped as revoked, or the mark was not cleared', async () => {
  const r = rig()
  r.script.push({ kind: 'revoked', message: 'gone' })
  assert.equal(await r.c.tryAgain(), false, 'idle')
  r.c.start()
  await settle()
  r.clearResult = false
  assert.equal(await r.c.tryAgain(), false)
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'stopped')

  const t = rig()
  t.script.push({ kind: 'trust_list_changed', code: 'X' })
  t.c.start()
  await settle()
  assert.equal(await t.c.tryAgain(), false)
  assert.deepEqual(t.clears, [])
})

test('needs_confirmation stops with the head; confirm pins the shown digest and dials again', async () => {
  const r = rig()
  const result = { kind: 'needs_confirmation', head: HEAD, headRecord: new Uint8Array(3) }
  r.script.push(result, ready(makeConn()))
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'stopped')
  assert.equal(r.c.state.reason.kind, 'needs_confirmation')
  assert.deepEqual(r.c.state.reason.head, HEAD)
  await advance(120_000)
  assert.equal(r.calls.length, 1)
  assert.equal(await r.c.confirm(DIGEST), true)
  await settle()
  assert.deepEqual(r.confirms, [[ALIAS, result, DIGEST]])
  assert.equal(r.calls.length, 2)
  assert.equal(r.c.state.kind, 'ready')
})

test('every dial logs its attempt number, which is how a locked run shows the timers firing', async () => {
  const r = rig()
  r.script.push(retry(), retry(), ready(makeConn()))
  r.c.start()
  await settle()
  await advance(1000); await advance(2000)
  const dials = r.logs().filter(m => m.startsWith('reconnect: dial attempt='))
  assert.deepEqual(dials, ['reconnect: dial attempt=1', 'reconnect: dial attempt=2', 'reconnect: dial attempt=3'])
})

test('a refused confirmation stays stopped, dials nothing and says why', async () => {
  const r = rig()
  r.script.push({ kind: 'needs_confirmation', head: HEAD, headRecord: new Uint8Array(3) })
  r.c.start()
  await settle()
  r.confirmError = Object.assign(new Error('x'), { code: 'ConfirmedDigestMismatch' })
  assert.equal(await r.c.confirm('00'.repeat(32)), false)
  await settle()
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'stopped')
  assert.ok(r.logs().some(m => m.includes('ConfirmedDigestMismatch')))
  const idle = rig()
  assert.equal(await idle.c.confirm(DIGEST), false, 'nothing to confirm')
  assert.deepEqual(idle.confirms, [])
})

test('repair_needed stops with a pair-again message', async () => {
  const r = rig()
  r.script.push(thrown('repair_needed'))
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'stopped')
  assert.equal(r.c.state.reason.kind, 'repair_needed')
  assert.match(r.c.state.reason.message, /pair/i)
  await advance(120_000)
  assert.equal(r.calls.length, 1)
})

test('relay_refused is retried 3 times and the 4th refusal stops as repair_needed', async () => {
  const r = rig()
  for (let i = 0; i < 4; i++) r.script.push(thrown('relay_refused'))
  r.c.start()
  await settle()
  for (const d of [1000, 2000, 4000]) { assert.equal(r.c.state.kind, 'backoff'); await advance(d) }
  assert.equal(r.calls.length, 4)
  assert.equal(r.c.state.kind, 'stopped')
  assert.equal(r.c.state.reason.kind, 'repair_needed')
  await advance(120_000)
  assert.equal(r.calls.length, 4)
})

test('host_offline never counts toward the refusal limit: it backs off and logs the relay code', async () => {
  const r = rig()
  for (let i = 0; i < 6; i++) r.script.push(thrown('host_offline', '4404'))
  r.script.push(ready(makeConn()))
  r.c.start()
  await settle()
  for (const d of [1000, 2000, 4000, 8000, 16_000, 30_000]) { assert.equal(r.c.state.kind, 'backoff'); await advance(d) }
  assert.equal(r.calls.length, 7)
  assert.equal(r.c.state.kind, 'ready')
  assert.ok(r.logs().includes('reconnect: dial failed (host_offline 4404)'))
})

test('host_offline does not reset an earlier relay_refused streak into a stop', async () => {
  const r = rig()
  r.script.push(thrown('relay_refused', '4401'), thrown('relay_refused', '4401'), thrown('relay_refused', '4401'), thrown('host_offline', '4404'), ready(makeConn()))
  r.c.start()
  await settle()
  for (const d of [1000, 2000, 4000, 8000]) await advance(d)
  assert.equal(r.c.state.kind, 'ready')
})

test('a ready connection clears the relay_refused streak', async () => {
  const r = rig()
  r.script.push(thrown('relay_refused'), thrown('relay_refused'), thrown('relay_refused'), ready(makeConn()),
    thrown('relay_refused'), thrown('relay_refused'), thrown('relay_refused'), ready(makeConn()))
  r.c.start()
  await settle()
  await advance(1000); await advance(2000); await advance(4000)
  assert.equal(r.c.state.kind, 'ready')
  r.calls[3].opts.onClose(new FakeError('closed'))
  await settle()
  for (let i = 0; i < 3; i++) await advance(r.c.state.delayMs)
  assert.equal(r.c.state.kind, 'backoff')
  await advance(r.c.state.delayMs)
  assert.equal(r.c.state.kind, 'ready')
})

test('other transport errors back off', async () => {
  for (const code of ['timeout', 'closed', 'key_unavailable', 'protocol', 'host_error']) {
    const r = rig()
    r.script.push(thrown(code, 'busy'), ready(makeConn()))
    r.c.start()
    await settle()
    assert.equal(r.c.state.kind, 'backoff', code)
    await advance(1000)
    assert.equal(r.c.state.kind, 'ready', code)
  }
})

test('an unexpected error backs off and logs only a fixed word, never its message', async () => {
  const r = rig()
  r.script.push(() => { throw new Error('secret-looking text') }, ready(makeConn()))
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'backoff')
  assert.ok(!JSON.stringify(r.events).includes('secret-looking'))
  assert.ok(r.logs().some(m => m.includes('unexpected')))
})

test('a closed connection backs off and dials again with a fresh reset', async () => {
  const r = rig()
  const first = makeConn()
  r.script.push(ready(first), ready(makeConn()))
  r.c.start()
  await settle()
  r.calls[0].opts.onClose(new FakeError('closed'))
  await settle()
  assert.equal(r.c.state.kind, 'backoff')
  assert.equal(first.closes, 1, 'the dead connection is released')
  await advance(1000)
  assert.equal(r.c.state.kind, 'ready')
  assert.equal(r.resets().length, 2)
  assert.deepEqual(r.states.map(s => s.kind), ['connecting', 'ready', 'backoff', 'connecting', 'ready'])
  assert.equal(r.states[3].sessions, undefined, 'no stale list while connecting')
})

test('a close during the dial or the pin check is left to the dial itself', async () => {
  const r = rig()
  const d = deferred()
  r.script.push(() => d.promise, ready(makeConn()))
  r.c.start()
  await settle()
  r.calls[0].opts.onClose(new FakeError('closed'))
  await advance(5000)
  assert.equal(r.calls.length, 1, 'no second dial while the first is pending')
  d.reject(new FakeError('closed'))
  await settle()
  assert.equal(r.c.state.kind, 'backoff')
  assert.equal(r.delays().length, 1)
})

test('a failing session list releases the connection and backs off', async () => {
  const r = rig()
  const conn = makeConn({ listError: new FakeError('closed') })
  r.script.push(ready(conn), ready(makeConn()))
  r.c.start()
  await settle()
  assert.equal(conn.closes, 1)
  assert.equal(r.c.state.kind, 'backoff')
  await advance(1000)
  assert.equal(r.c.state.kind, 'ready')
})

test('only one dial is in flight; triggers while connecting are ignored', async () => {
  const r = rig()
  const d = deferred()
  r.script.push(() => d.promise)
  r.c.start()
  r.c.start()
  await settle()
  // Away longer than REDIAL_AFTER_AWAY_MS (30 s) but still inside the 45 s dial deadline.
  r.c.appState('background'); await advance(35_000); r.c.appState('active')
  await settle()
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'connecting')
  d.resolve(ready(makeConn()))
  await settle()
  assert.equal(r.c.state.kind, 'ready')
})

test('AppState active ends a backoff early, but not within 2 s of the last dial', async () => {
  const r = rig()
  for (let i = 0; i < 4; i++) r.script.push(retry())
  r.script.push(ready(makeConn()))
  r.c.start()
  await settle()
  await advance(1000); await advance(2000); await advance(4000)
  assert.equal(r.calls.length, 4)
  assert.equal(r.c.state.delayMs, 8000)
  await advance(500)
  r.c.appState('active')
  await settle()
  assert.equal(r.calls.length, 4, 'too soon after the last dial')
  await advance(2000)
  r.c.appState('active')
  await settle()
  assert.equal(r.calls.length, 5, 'dials at once')
  assert.equal(r.c.state.kind, 'ready')
  await advance(60_000)
  assert.equal(r.calls.length, 5, 'the old timer is gone')
})

test('AppState: a ready connection is kept in the background and probed after a short absence', async () => {
  const r = rig()
  const conn = makeConn()
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  r.c.appState('active')
  await settle()
  assert.equal(conn.infos, 0, 'never left')
  r.c.appState('background')
  await advance(10_000)
  assert.equal(conn.closes, 0, 'background does not disconnect')
  r.c.appState('active')
  await settle()
  assert.equal(conn.infos, 1)
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'ready')
  assert.ok(r.logs().some(m => m.includes('appState=active')))
})

test('AppState: a failed probe drops the connection into the backoff', async () => {
  const r = rig()
  const conn = makeConn({ infoError: new FakeError('timeout') })
  r.script.push(ready(conn), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.appState('background')
  await advance(5_000)
  r.c.appState('active')
  await settle()
  assert.equal(conn.closes, 1)
  assert.equal(r.c.state.kind, 'backoff')
  await advance(1000)
  assert.equal(r.c.state.kind, 'ready')
})

test('AppState: 30 s or more in the background closes and redials at once', async () => {
  const r = rig()
  const first = makeConn()
  r.script.push(ready(first), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.appState('background')
  await advance(30_000)
  r.c.appState('active')
  await settle()
  assert.equal(first.infos, 0)
  assert.equal(first.closes, 1)
  assert.equal(r.calls.length, 2)
  assert.equal(r.resets().length, 2)
  assert.equal(r.c.state.kind, 'ready')
  r.calls[0].opts.onClose(new FakeError('closed'))
  await advance(60_000)
  assert.equal(r.calls.length, 2, 'the old connection cannot trigger a backoff')
})

test('AppState: 30 s away with the connection service running probes instead of redialling', async () => {
  const r = rig({ isServiceRunning: () => true })
  const first = makeConn()
  r.script.push(ready(first), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.appState('background')
  await advance(60_000)
  r.c.appState('active')
  await settle()
  assert.equal(first.infos, 1)
  assert.equal(first.closes, 0)
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'ready')
})

test('AppState: after a successful long-away probe the session list is refreshed', async () => {
  const options = { sessions: [S1] }
  const r = rig({ isServiceRunning: () => true })
  const first = makeConn(options)
  r.script.push(ready(first))
  r.c.start()
  await settle()
  assert.deepEqual(r.c.state.sessions, [S1])
  options.sessions = [S1, S2]
  r.c.appState('background')
  await advance(60_000)
  r.c.appState('active')
  await settle()
  assert.equal(first.infos, 1)
  assert.equal(first.lists, 2)
  assert.equal(first.closes, 0)
  assert.equal(r.calls.length, 1)
  assert.deepEqual(r.c.state.sessions, [S1, S2])
})

test('AppState: a failed probe after a long away drops into the backoff', async () => {
  const r = rig({ isServiceRunning: async () => true })
  const first = makeConn({ infoError: new FakeError('timeout') })
  r.script.push(ready(first), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.appState('background')
  await advance(60_000)
  r.c.appState('active')
  await settle()
  assert.equal(first.closes, 1)
  assert.equal(r.c.state.kind, 'backoff')
})

test('AppState: 30 s away with the connection service not running still redials', async () => {
  const r = rig({ isServiceRunning: () => false })
  const first = makeConn()
  r.script.push(ready(first), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.appState('background')
  await advance(60_000)
  r.c.appState('active')
  await settle()
  assert.equal(first.infos, 0)
  assert.equal(first.closes, 1)
  assert.equal(r.calls.length, 2)
})

test('the detail line uses the initial app state, never unknown', async () => {
  const r = rig({ initialAppState: 'active' })
  r.script.push(ready(makeConn()))
  r.c.start()
  await settle()
  assert.ok(r.logs().includes('reconnect: detail appState=active attempt=1'))
  assert.ok(!r.logs().some(m => m.includes('appState=unknown')))
})

test('AppState does nothing while stopped', async () => {
  const r = rig()
  r.script.push({ kind: 'trust_list_changed', code: 'X' })
  r.c.start()
  await settle()
  r.c.appState('background'); await advance(60_000); r.c.appState('active')
  await settle()
  assert.equal(r.calls.length, 1)
})

test('stop during a dial: the late ready connection is closed and nothing is listed', async () => {
  const r = rig()
  const d = deferred()
  const conn = makeConn()
  r.script.push(() => d.promise)
  r.c.start()
  await settle()
  r.c.stop()
  assert.equal(r.c.state.kind, 'idle')
  d.resolve(ready(conn))
  await settle()
  assert.equal(conn.closes, 1)
  assert.equal(conn.lists, 0)
  assert.equal(r.c.state.kind, 'idle')
})

test('stop clears the backoff timer and closes a ready connection; start works again', async () => {
  const r = rig()
  r.script.push(retry(), ready(makeConn()))
  r.c.start()
  await settle()
  r.c.stop()
  await advance(120_000)
  assert.equal(r.calls.length, 1)
  assert.equal(r.c.state.kind, 'idle')
  r.c.start()
  await settle()
  assert.equal(r.c.state.kind, 'ready')
  const next = makeConn()
  r.script.push(ready(next))
  r.c.stop()
  assert.equal(r.c.state.kind, 'idle')
  r.c.start()
  await settle()
  assert.equal(next.closes, 0)
  r.c.stop()
  assert.equal(next.closes, 1)
})

test('push frames reach the consumer with their generation; frames of an old generation are dropped', async () => {
  const r = rig()
  r.script.push(ready(makeConn()), ready(makeConn()))
  r.c.start()
  await settle()
  const frame = { event: 'session.resync', session_id: 's1' }
  r.calls[0].opts.onPush(frame)
  const first = r.events.filter(e => e.type === 'push')
  assert.equal(first.length, 1)
  assert.equal(first[0].frame, frame)
  const gen1 = first[0].gen
  r.calls[0].opts.onClose(new FakeError('closed'))
  await advance(1000)
  r.calls[0].opts.onPush({ event: 'stale' })
  assert.equal(r.events.filter(e => e.type === 'push').length, 1, 'stale frame dropped')
  r.calls[1].opts.onPush({ event: 'fresh' })
  const pushes = r.events.filter(e => e.type === 'push')
  assert.equal(pushes.length, 2)
  assert.ok(pushes[1].gen > gen1)
  assert.equal(r.resets()[1].gen, pushes[1].gen)
})

test('follow subscribes after the list, with no since, and again on every reconnect', async () => {
  const r = rig()
  const one = makeConn(), two = makeConn()
  r.script.push(ready(one), ready(two))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  assert.deepEqual(one.subscribes, [['s1']])
  r.calls[0].opts.onClose(new FakeError('closed'))
  await advance(1000)
  assert.deepEqual(two.ops, ['list', 'subscribe'])
  assert.deepEqual(two.subscribes, [['s1']])
  assert.equal(two.subscribes[0].length, 1, 'no since: the host resyncs')
  assert.equal(r.c.followed, 's1')
})

test('follow before the connection is ready is applied once it is', async () => {
  const r = rig()
  const conn = makeConn()
  r.script.push(ready(conn))
  await r.c.follow('s2')
  r.c.start()
  await settle()
  assert.deepEqual(conn.subscribes, [['s2']])
})

test('a followed session missing from the new list is dropped, not subscribed', async () => {
  const r = rig()
  const two = makeConn({ sessions: [S2] })
  r.script.push(ready(makeConn()), ready(two))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  r.calls[0].opts.onClose(new FakeError('closed'))
  await advance(1000)
  assert.deepEqual(two.subscribes, [])
  assert.equal(r.c.followed, null)
  assert.ok(r.logs().some(m => m.includes('gone')))
  assert.equal(r.c.state.kind, 'ready')
})

test('a followed session that already ended (unsubscribe not_found) does not stop following the new one', async () => {
  const r = rig()
  const notFound = Object.assign(new Error('x'), { code: 'host_error', detail: 'not_found' })
  const conn = makeConn({ unsubscribeError: notFound })
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  await r.c.follow('s2')
  assert.deepEqual(conn.unsubscribes, ['s1'])
  assert.deepEqual(conn.subscribes, [['s1'], ['s2']])
  assert.equal(r.c.followed, 's2')
  assert.equal(conn.closes, 0)
})

test('following another session unsubscribes the first; follow(null) unsubscribes', async () => {
  const r = rig()
  const conn = makeConn()
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  await r.c.follow('s2')
  assert.deepEqual(conn.unsubscribes, ['s1'])
  assert.deepEqual(conn.subscribes, [['s1'], ['s2']])
  await r.c.follow(null)
  assert.deepEqual(conn.unsubscribes, ['s1', 's2'])
  assert.equal(r.c.followed, null)
  await r.c.follow('missing')
  assert.equal(r.c.followed, null)
  assert.equal(conn.subscribes.length, 2)
})

test('a host refusal of the subscription is logged and the connection stays ready', async () => {
  const r = rig()
  const conn = makeConn({ subscribeError: new FakeError('host_error', 'not_found') })
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  assert.equal(r.c.state.kind, 'ready')
  assert.equal(conn.closes, 0)
  assert.ok(r.logs().some(m => m.includes('not_found')))
})

test('a transport failure while subscribing drops the connection', async () => {
  const r = rig()
  const conn = makeConn({ subscribeError: new FakeError('closed') })
  r.script.push(ready(conn), ready(makeConn()))
  r.c.start()
  await settle()
  await r.c.follow('s1')
  assert.equal(conn.closes, 1)
  assert.equal(r.c.state.kind, 'backoff')
})

test('refreshSessions lists again while ready', async () => {
  const r = rig()
  const conn = makeConn()
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  await r.c.refreshSessions()
  assert.equal(conn.lists, 2)
  assert.equal(r.c.state.kind, 'ready')
  const idle = rig()
  await idle.c.refreshSessions()
  assert.equal(idle.c.state.kind, 'idle')
})

test('prompt: rejects as closed when not ready, and sends through the live connection when ready', async () => {
  const idle = rig()
  await assert.rejects(idle.c.prompt({ text: 'x' }), { code: 'closed' })
  const r = rig()
  const conn = makeConn()
  conn.prompt = async params => { conn.prompts = [...(conn.prompts ?? []), params]; return { status: 'accepted' } }
  r.script.push(ready(conn))
  await assert.rejects(r.c.prompt({ text: 'early' }), { code: 'closed' }, 'before the dial finishes')
  r.c.start()
  await settle()
  assert.deepEqual(await r.c.prompt({ text: 'x' }), { status: 'accepted' })
  assert.deepEqual(conn.prompts, [{ text: 'x' }])
})

test('prompt: a host refusal is logged and the connection stays ready', async () => {
  const r = rig()
  const conn = makeConn()
  conn.prompt = async () => { throw new FakeError('host_error', 'conflict') }
  r.script.push(ready(conn))
  r.c.start()
  await settle()
  await assert.rejects(r.c.prompt({}), { code: 'host_error', detail: 'conflict' })
  assert.equal(r.c.state.kind, 'ready')
  assert.equal(conn.closes, 0)
  assert.ok(r.logs().some(m => m.includes('prompt refused (conflict)')))
})

test('prompt: a transport failure drops the connection and rejects', async () => {
  const r = rig()
  const conn = makeConn()
  conn.prompt = async () => { throw new FakeError('closed') }
  r.script.push(ready(conn), ready(makeConn()))
  r.c.start()
  await settle()
  await assert.rejects(r.c.prompt({}), { code: 'closed' })
  assert.equal(conn.closes, 1)
  assert.equal(r.c.state.kind, 'backoff')
})

test('the dial receives the paired record it was created with', async () => {
  const r = rig()
  r.script.push(thrown('repair_needed'))
  r.c.start()
  await settle()
  assert.equal(r.calls[0].record, RECORD)
})

// The phone locked: React Native's JS timers never fire, but the clock moves and the foreground service
// sends native ticks. `frozen` replaces the (mocked) global setTimeout with one that never fires.
async function frozen(body) {
  const timers = globalThis.setTimeout
  globalThis.setTimeout = () => 0
  try { await body() } finally { globalThis.setTimeout = timers }
}
const tickAfter = async ms => { mock.timers.tick(ms); emitNativeTick(); await settle() }

test('locked: with the JS timers frozen, native ticks run the backoff and dial again', async () => {
  await frozen(async () => {
    const r = rig()
    r.script.push(thrown('timeout'), thrown('timeout'), ready(makeConn()))
    r.c.start()
    await settle()
    assert.equal(r.c.state.kind, 'backoff')
    await tickAfter(999)
    assert.equal(r.calls.length, 1, 'not due yet')
    await tickAfter(1)
    assert.equal(r.calls.length, 2)
    await tickAfter(2000)
    assert.equal(r.calls.length, 3)
    assert.equal(r.c.state.kind, 'ready')
    assert.deepEqual(r.logs().filter(m => m.startsWith('reconnect: dial attempt=')),
      ['reconnect: dial attempt=1', 'reconnect: dial attempt=2', 'reconnect: dial attempt=3'])
  })
})

test('a dial that never settles ends at the overall deadline and backs off', async () => {
  const r = rig()
  const hung = deferred()
  r.script.push(() => hung.promise, ready(makeConn()))
  r.c.start()
  await settle()
  await advance(DIAL_DEADLINE_MS - 1)
  assert.equal(r.c.state.kind, 'connecting')
  await advance(1)
  assert.equal(r.c.state.kind, 'backoff')
  assert.ok(r.logs().includes('reconnect: dial failed (timeout)'))
  await advance(1000)
  assert.equal(r.calls.length, 2)
  assert.equal(r.c.state.kind, 'ready')
})

test('locked: the overall dial deadline also holds on native ticks alone', async () => {
  await frozen(async () => {
    const r = rig()
    r.script.push(() => new Promise(() => {}), ready(makeConn()))
    r.c.start()
    await settle()
    await tickAfter(DIAL_DEADLINE_MS)
    assert.equal(r.c.state.kind, 'backoff')
    await tickAfter(1000)
    assert.equal(r.calls.length, 2)
  })
})

test('a connection that arrives after the dial deadline is closed and ignored', async () => {
  const r = rig()
  const late = deferred()
  const conn = makeConn()
  r.script.push(() => late.promise, ready(makeConn()))
  r.c.start()
  await settle()
  await advance(DIAL_DEADLINE_MS)
  late.resolve(ready(conn))
  await settle()
  assert.equal(conn.closes, 1)
  assert.equal(conn.lists, 0)
  assert.equal(r.c.state.kind, 'backoff')
})

test('the dial deadline aborts the in-flight attempt through the signal it was given', async () => {
  const r = rig()
  let signal
  r.script.push(opts => { signal = opts.signal; return new Promise(() => {}) })
  r.c.start()
  await settle()
  assert.ok(signal instanceof AbortSignal, 'the dial receives an abort signal')
  await advance(DIAL_DEADLINE_MS - 1)
  assert.equal(signal.aborted, false)
  await advance(1)
  assert.equal(signal.aborted, true)
})

test('a dial that finishes in time is never aborted', async () => {
  const r = rig()
  let signal
  r.script.push(opts => { signal = opts.signal; return ready(makeConn()) })
  r.c.start()
  await settle()
  await advance(DIAL_DEADLINE_MS * 2)
  assert.equal(signal.aborted, false)
})

test('a hung dial that rejects after its deadline is not counted twice and does not restart the backoff', async () => {
  const r = rig()
  const hung = deferred()
  r.script.push(() => hung.promise, ready(makeConn()))
  r.c.start()
  await settle()
  await advance(DIAL_DEADLINE_MS)
  assert.equal(r.c.state.kind, 'backoff')
  const before = { states: r.states.length, failed: r.logs().filter(m => m.startsWith('reconnect: dial failed')).length }
  assert.deepEqual(r.delays(), [1000])
  hung.reject(new FakeError('relay_refused')) // a late refusal must not count towards the refusal limit either
  await settle()
  assert.equal(r.states.length, before.states, 'no new state')
  assert.equal(r.logs().filter(m => m.startsWith('reconnect: dial failed')).length, before.failed, 'logged once')
  await advance(999)
  assert.equal(r.calls.length, 1, 'the original backoff timer was not restarted')
  await advance(1)
  assert.equal(r.calls.length, 2)
  assert.deepEqual(r.delays(), [1000])
  assert.equal(r.c.state.kind, 'ready')
})

test('a dial that finishes in time clears its deadline', async () => {
  const r = rig()
  r.script.push(ready(makeConn()))
  r.c.start()
  await settle()
  await advance(DIAL_DEADLINE_MS * 2)
  assert.equal(r.c.state.kind, 'ready')
  assert.equal(r.calls.length, 1)
})
