import assert from 'node:assert/strict'
import { test } from 'node:test'

const { createReconnectManager } = await import('../src/reconnect-manager.ts')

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
