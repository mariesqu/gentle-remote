import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs' // resolves the extension-less imports between the sources

const { createReconnectManager } = await import('../src/reconnect-manager.ts')
const { wireReconnect, newGate, mountExclusive } = await import('../src/reconnect-core.ts')
const { createConnectionService } = await import('../src/connection-service.ts')
const { matchesDigestPrefix } = await import('../src/confirm-prefix.ts')

const ONE = { conn: 'gr-conn-' + '1'.repeat(32), state: 'activated', host: { relayHostId: 'abcdef0123456789' } }
const TWO = { conn: 'gr-conn-' + '2'.repeat(32), state: 'unconfirmed', host: { relayHostId: 'ffffff0123456789' } }
const LEGACY = { state: 'activated' }

function rig(records) {
  const r = { records, made: [], serviceKinds: [], disposed: 0, lines: [] }
  r.service = { update: async kinds => { r.serviceKinds.push(kinds) }, dispose: async () => { r.disposed++ } }
  r.deps = {
    loadRecords: async () => r.records,
    createController: (record, hooks) => {
      const c = {
        record, hooks, state: { kind: 'idle' }, followed: null,
        started: 0, stopped: 0, appStates: [], follows: [],
        start() { c.started++; c.set({ kind: 'connecting', attempt: 1 }) },
        stop() { c.stopped++; c.set({ kind: 'idle' }) },
        appState(v) { c.appStates.push(v) },
        follow: async id => { c.follows.push(id); c.followed = id },
        set(state) { c.state = state; hooks.onState(state) },
      }
      r.made.push(c)
      return c
    },
    service: r.service,
    onEvent: (label, event) => r.lines.push([label, event]),
  }
  r.m = createReconnectManager(r.deps)
  return r
}

test('refresh creates and starts one controller per record with a connection alias', async () => {
  const r = rig([ONE, LEGACY, TWO])
  await r.m.refresh()
  assert.equal(r.made.length, 2)
  assert.deepEqual(r.made.map(c => c.started), [1, 1])
  assert.deepEqual(r.m.rows().map(row => [row.conn, row.label]), [[ONE.conn, 'Mac abcdef'], [TWO.conn, 'Mac ffffff']])
  assert.equal(r.m.rows()[0].controller, r.made[0])
})

test('a record without relay data still gets a row with a fixed label', async () => {
  const r = rig([{ conn: ONE.conn, state: 'activated' }])
  await r.m.refresh()
  assert.equal(r.m.rows()[0].label, 'Mac ??????')
})

test('refreshing again keeps the same controllers; a removed record is stopped and dropped', async () => {
  const r = rig([ONE, TWO])
  await r.m.refresh()
  await r.m.refresh()
  assert.equal(r.made.length, 2)
  assert.deepEqual(r.made.map(c => c.started), [1, 1])
  r.records = [TWO]
  await r.m.refresh()
  assert.equal(r.made[0].stopped, 1)
  assert.deepEqual(r.m.rows().map(row => row.conn), [TWO.conn])
  r.records = [ONE, TWO]
  await r.m.refresh()
  assert.equal(r.made.length, 3, 'a record that comes back gets a new controller')
})

test('every state change tells the service the kinds of all controllers', async () => {
  const r = rig([ONE, TWO])
  await r.m.refresh()
  assert.deepEqual(r.serviceKinds.at(-1), ['connecting', 'connecting'])
  r.made[0].set({ kind: 'ready', sessions: [] })
  assert.deepEqual(r.serviceKinds.at(-1), ['ready', 'connecting'])
  r.made[1].set({ kind: 'stopped', reason: { kind: 'revoked', message: 'x' } })
  assert.deepEqual(r.serviceKinds.at(-1), ['ready', 'stopped'])
})

test('removing the last record lets the service stop', async () => {
  const r = rig([ONE])
  await r.m.refresh()
  r.records = []
  await r.m.refresh()
  assert.deepEqual(r.serviceKinds.at(-1), [])
})

test('subscribers hear state changes and refreshes until they unsubscribe', async () => {
  const r = rig([ONE])
  let heard = 0
  const off = r.m.subscribe(() => { heard++ })
  await r.m.refresh()
  const afterRefresh = heard
  assert.ok(afterRefresh >= 1)
  r.made[0].set({ kind: 'ready', sessions: [] })
  assert.equal(heard, afterRefresh + 1)
  off()
  r.made[0].set({ kind: 'idle' })
  assert.equal(heard, afterRefresh + 1)
})

test('controller events reach the sink with the Mac label', async () => {
  const r = rig([ONE])
  await r.m.refresh()
  const event = { type: 'log', message: 'reconnect: authenticated locked=true' }
  r.made[0].hooks.onEvent(event)
  assert.deepEqual(r.lines, [['Mac abcdef', event]])
})

test('appState goes to every controller', async () => {
  const r = rig([ONE, TWO])
  await r.m.refresh()
  r.m.appState('background')
  r.m.appState('active')
  assert.deepEqual(r.made.map(c => c.appStates), [['background', 'active'], ['background', 'active']])
})

test('dispose stops every controller and the service, and later refreshes do nothing', async () => {
  const r = rig([ONE, TWO])
  await r.m.refresh()
  await r.m.dispose()
  assert.deepEqual(r.made.map(c => c.stopped), [1, 1])
  assert.equal(r.disposed, 1)
  assert.deepEqual(r.m.rows(), [])
  await r.m.refresh()
  assert.equal(r.made.length, 2)
})

test('a failing record load leaves the controllers alone', async () => {
  const r = rig([ONE])
  await r.m.refresh()
  r.deps.loadRecords = async () => { throw new Error('storage') }
  await r.m.refresh()
  assert.deepEqual(r.m.rows().map(row => row.conn), [ONE.conn])
  assert.equal(r.made[0].stopped, 0)
})

// ---- wiring (reconnect-core): the AppState event, the evidence lines and the lifecycle ----

const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

function fakeControllers() {
  const f = { made: [] }
  f.createController = (record, hooks) => {
    const c = {
      record, hooks, state: { kind: 'idle' }, followed: null, appStates: [], stopped: 0,
      start() { c.set({ kind: 'connecting', attempt: 1 }) },
      stop() { c.stopped++; c.set({ kind: 'idle' }) },
      appState(v) { c.appStates.push(v) },
      follow: async () => {},
      set(state) { c.state = state; hooks.onState(state) },
    }
    f.made.push(c)
    return c
  }
  return f
}
function appStateSource() {
  const s = { handlers: [], removed: 0 }
  s.addEventListener = (type, handler) => {
    assert.equal(type, 'change')
    s.handlers.push(handler)
    return { remove() { s.removed++ } }
  }
  return s
}

test('AppState active reconciles the service first, then reaches every controller and reloads the records', async () => {
  const f = fakeControllers()
  const source = appStateSource()
  const order = []
  let loads = 0
  const service = { update: async () => {}, dispose: async () => {}, reconcile: async () => { order.push('reconcile') } }
  const wired = wireReconnect({
    appState: source, service, loadRecords: async () => { loads++; return [ONE, TWO] },
    createController: (record, hooks) => {
      const c = f.createController(record, hooks)
      const original = c.appState
      c.appState = value => { order.push(`${record.conn.slice(-1)}:${value}`); original(value) }
      return c
    },
  })
  await wired.manager.refresh()
  assert.equal(source.handlers.length, 1)
  source.handlers[0]('background')
  assert.deepEqual(order, ['1:background', '2:background'], 'background does not reconcile')
  const before = loads
  source.handlers[0]('active')
  await wait(5)
  assert.deepEqual(order.slice(2), ['reconcile', '1:active', '2:active'])
  assert.ok(loads > before, 'the records are reloaded')
  assert.deepEqual(f.made.map(c => c.appStates), [['background', 'active'], ['background', 'active']])
})

test('the reconnect evidence lines go to the console; the log carries every line with its Mac label', async () => {
  const f = fakeControllers()
  const lines = []
  const wired = wireReconnect({
    appState: appStateSource(), service: { update: async () => {}, dispose: async () => {}, reconcile: async () => {} },
    loadRecords: async () => [ONE], createController: f.createController, console: line => lines.push(line),
  })
  await wired.manager.refresh()
  const { hooks } = f.made[0]
  hooks.onEvent({ type: 'log', message: 'reconnect: authenticated locked=true' })
  hooks.onEvent({ type: 'log', message: 'followed session gone' })
  hooks.onEvent({ type: 'push', gen: 1, frame: { event: 'keepalive' } })
  hooks.onEvent({ type: 'push', gen: 1, frame: { event: 'session.resync', revision: 3, snapshot: { text: 'SECRET' } } })
  assert.deepEqual(lines, ['reconnect: authenticated locked=true'])
  const kept = wired.log.lines()
  assert.equal(kept.length, 3)
  assert.match(kept[0], / Mac abcdef reconnect: authenticated locked=true$/)
  assert.match(kept[2], / Mac abcdef push session.resync rev=3$/)
  assert.ok(!kept.join('\n').includes('SECRET'))
})

test('dispose removes the AppState listener, stops the controllers and stops the service', async () => {
  const f = fakeControllers()
  const source = appStateSource()
  let disposed = 0
  const wired = wireReconnect({
    appState: source, service: { update: async () => {}, dispose: async () => { await wait(5); disposed++ }, reconcile: async () => {} },
    loadRecords: async () => [ONE], createController: f.createController,
  })
  await wired.manager.refresh()
  await wired.dispose()
  assert.equal(source.removed, 1)
  assert.equal(f.made[0].stopped, 1)
  assert.equal(disposed, 1, 'dispose waits for the service')
})

function instance(events, name, slowStartMs = 0) {
  return async () => {
    events.push(`start ${name}`)
    await wait(slowStartMs)
    return { manager: null, log: null, dispose: async () => { await wait(10); events.push(`dispose ${name}`) } }
  }
}

test('a StrictMode mount, unmount and mount starts one instance', async () => {
  const events = []
  const gate = newGate()
  mountExclusive(gate, instance(events, 1), () => events.push('ready 1'))()
  mountExclusive(gate, instance(events, 2), () => events.push('ready 2'))
  await wait(40)
  assert.deepEqual(events, ['start 2', 'ready 2'])
})

test('a new instance starts only after the previous one finished disposing', async () => {
  const events = []
  const gate = newGate()
  const off1 = mountExclusive(gate, instance(events, 1), () => events.push('ready 1'))
  await wait(5)
  off1()
  mountExclusive(gate, instance(events, 2), () => events.push('ready 2'))
  await wait(60)
  assert.deepEqual(events, ['start 1', 'ready 1', 'dispose 1', 'start 2', 'ready 2'])
})

test('an instance still starting when it is unmounted is disposed before the next one starts', async () => {
  const events = []
  const gate = newGate()
  const off1 = mountExclusive(gate, instance(events, 1, 20), () => events.push('ready 1'))
  await wait(5)
  off1()
  mountExclusive(gate, instance(events, 2), () => events.push('ready 2'))
  await wait(80)
  assert.deepEqual(events, ['start 1', 'dispose 1', 'start 2', 'ready 2'])
})

test('a failed start does not wedge the next mount', async () => {
  const events = []
  const gate = newGate()
  const off1 = mountExclusive(gate, async () => { throw new Error('native load failed') }, () => events.push('ready 1'))
  await wait(5)
  off1()
  mountExclusive(gate, instance(events, 2), () => events.push('ready 2'))
  await wait(40)
  assert.deepEqual(events, ['start 2', 'ready 2'])
})

test('two instances in turn over one shared service leave the native service running', async () => {
  const native = { running: false }
  const calls = []
  const shared = createConnectionService({
    start: () => { native.running = true; calls.push('start') },
    update: () => native.running,
    isRunning: () => native.running,
    stop: () => { native.running = false; calls.push('stop') },
  })
  const gate = newGate()
  const f1 = fakeControllers(), f2 = fakeControllers()
  const wire = f => async () => wireReconnect({
    appState: appStateSource(), service: shared, loadRecords: async () => [ONE], createController: f.createController,
  })
  const off1 = mountExclusive(gate, wire(f1), () => {})
  await wait(10)
  off1()
  mountExclusive(gate, wire(f2), () => {})
  await wait(40)
  assert.deepEqual(calls, ['start', 'stop', 'start'])
  assert.equal(native.running, true)
  assert.equal(f2.made[0].state.kind, 'connecting')
})

// ---- the typed digest prefix ----

const DIGEST = 'ab12cd34' + 'ef'.repeat(28)

test('the typed prefix must be at least 8 hex characters of the host digest', () => {
  assert.equal(matchesDigestPrefix('ab12cd34', DIGEST), true)
  assert.equal(matchesDigestPrefix(' AB12 cd34 ', DIGEST), true, 'case and spaces are ignored')
  assert.equal(matchesDigestPrefix('ab12cd34efef', DIGEST), true, 'the Mac prints 12')
  assert.equal(matchesDigestPrefix(DIGEST, DIGEST), true)
})

test('a short, wrong, non-hex or overlong prefix does not match', () => {
  for (const typed of ['', 'ab12cd3', 'ab12cd35', 'zz12cd34', 'ab12cd34x', DIGEST + 'ab', '00000000']) {
    assert.equal(matchesDigestPrefix(typed, DIGEST), false, JSON.stringify(typed))
  }
})

test('a digest that is not 64 lowercase hex never matches', () => {
  assert.equal(matchesDigestPrefix('ab12cd34', 'ab12cd34'), false)
  assert.equal(matchesDigestPrefix('ab12cd34', ''), false)
  assert.equal(matchesDigestPrefix('ab12cd34', 'AB12CD34' + 'EF'.repeat(28)), false)
})
