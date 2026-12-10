import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { wireReconnect, resyncSession } = await import('../src/reconnect-core.ts')

const ONE = { conn: 'gr-conn-' + '1'.repeat(32), state: 'activated', host: { relayHostId: 'abcdef0123456789' } }
// Same first six characters of the relay host id, so the same display label as ONE.
const SAME_LABEL = { conn: 'gr-conn-' + '2'.repeat(32), state: 'activated', host: { relayHostId: 'abcdef9999999999' } }

async function rig(records = [ONE]) {
  const r = { hooks: new Map(), controllers: new Map(), console: [] }
  r.reconnect = wireReconnect({
    appState: { addEventListener: () => ({ remove() {} }) },
    service: { update: async () => {}, dispose: async () => {}, reconcile: async () => {} },
    loadRecords: async () => records,
    createController: (record, hooks) => {
      r.hooks.set(record.conn, hooks)
      const c = {
        state: { kind: 'idle' }, followed: null, follows: [],
        start() {}, stop() {}, appState() {},
        follow: async id => { c.follows.push(id); c.followed = id },
      }
      r.controllers.set(record.conn, c)
      return c
    },
    console: line => r.console.push(line),
  })
  await r.reconnect.manager.refresh()
  return r
}

test('frames carries every controller reset and push, keyed by the connection alias, and no log lines', async () => {
  const r = await rig()
  const seen = []
  r.reconnect.frames.subscribe((conn, event) => seen.push([conn, event]))
  const frame = { event: 'session.event', session_id: 's', revision: 1 }
  r.hooks.get(ONE.conn).onEvent({ type: 'reset', gen: 2 })
  r.hooks.get(ONE.conn).onEvent({ type: 'push', gen: 2, frame })
  r.hooks.get(ONE.conn).onEvent({ type: 'log', message: 'reconnect: dial attempt=1' })
  assert.deepEqual(seen, [[ONE.conn, { type: 'reset', gen: 2 }], [ONE.conn, { type: 'push', gen: 2, frame }]])
})

test('two Macs with the same display label are told apart by their connection alias', async () => {
  const r = await rig([ONE, SAME_LABEL])
  assert.deepEqual(r.reconnect.manager.rows().map(row => row.label), ['Mac abcdef', 'Mac abcdef'])
  const seen = []
  r.reconnect.frames.subscribe((conn, event) => seen.push([conn, event.gen]))
  r.hooks.get(ONE.conn).onEvent({ type: 'reset', gen: 1 })
  r.hooks.get(SAME_LABEL.conn).onEvent({ type: 'reset', gen: 2 })
  assert.deepEqual(seen, [[ONE.conn, 1], [SAME_LABEL.conn, 2]])
})

test('an unsubscribed listener hears nothing; a throwing listener breaks neither the others nor the log', async () => {
  const r = await rig()
  const heard = []
  const off = r.reconnect.frames.subscribe(() => heard.push('off'))
  off()
  r.reconnect.frames.subscribe(() => { throw new Error('ui bug') })
  r.reconnect.frames.subscribe(() => heard.push('on'))
  r.hooks.get(ONE.conn).onEvent({ type: 'push', gen: 1, frame: { event: 'session.resync', session_id: 's', revision: 4 } })
  r.hooks.get(ONE.conn).onEvent({ type: 'log', message: 'reconnect: authenticated locked=false' })
  assert.deepEqual(heard, ['on'])
  assert.deepEqual(r.console, ['reconnect: authenticated locked=false'])
  assert.ok(r.reconnect.log.lines().some(line => line.includes('push session.resync rev=4')))
})

test('the existing Reconnect members are unchanged', async () => {
  const r = await rig()
  assert.deepEqual(Object.keys(r.reconnect).sort(), ['dispose', 'frames', 'log', 'manager'])
})

test('resyncSession unfollows and follows again, so the host sends a fresh snapshot', async () => {
  const r = await rig()
  const c = r.controllers.get(ONE.conn)
  c.state = { kind: 'ready', sessions: [] }
  c.followed = 's1'
  assert.equal(await resyncSession(r.reconnect.manager, ONE.conn, 's1'), true)
  assert.deepEqual(c.follows, [null, 's1'])
  assert.equal(c.followed, 's1')
})

test('resyncSession does nothing when the Mac is unknown, not ready, or the session is not the followed one', async () => {
  const r = await rig()
  const c = r.controllers.get(ONE.conn)
  c.followed = 's1'
  assert.equal(await resyncSession(r.reconnect.manager, ONE.conn, 's1'), false) // not ready: the reconnect resubscribes
  c.state = { kind: 'ready', sessions: [] }
  assert.equal(await resyncSession(r.reconnect.manager, ONE.conn, 'other'), false)
  assert.equal(await resyncSession(r.reconnect.manager, 'gr-conn-none', 's1'), false)
  assert.deepEqual(c.follows, [])
})
