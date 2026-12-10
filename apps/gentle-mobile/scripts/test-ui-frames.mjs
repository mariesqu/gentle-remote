import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { wireReconnect } = await import('../src/reconnect-core.ts')

const ONE = { conn: 'gr-conn-' + '1'.repeat(32), state: 'activated', host: { relayHostId: 'abcdef0123456789' } }

async function rig() {
  const r = { hooks: null, console: [] }
  r.reconnect = wireReconnect({
    appState: { addEventListener: () => ({ remove() {} }) },
    service: { update: async () => {}, dispose: async () => {}, reconcile: async () => {} },
    loadRecords: async () => [ONE],
    createController: (_record, hooks) => {
      r.hooks = hooks
      return { state: { kind: 'idle' }, followed: null, start() {}, stop() {}, appState() {}, follow: async () => {} }
    },
    console: line => r.console.push(line),
  })
  await r.reconnect.manager.refresh()
  return r
}

test('frames carries every controller reset and push, with the Mac label, and no log lines', async () => {
  const r = await rig()
  const seen = []
  r.reconnect.frames.subscribe((label, event) => seen.push([label, event]))
  const frame = { event: 'session.event', session_id: 's', revision: 1 }
  r.hooks.onEvent({ type: 'reset', gen: 2 })
  r.hooks.onEvent({ type: 'push', gen: 2, frame })
  r.hooks.onEvent({ type: 'log', message: 'reconnect: dial attempt=1' })
  assert.deepEqual(seen, [['Mac abcdef', { type: 'reset', gen: 2 }], ['Mac abcdef', { type: 'push', gen: 2, frame }]])
})

test('an unsubscribed listener hears nothing; a throwing listener breaks neither the others nor the log', async () => {
  const r = await rig()
  const heard = []
  const off = r.reconnect.frames.subscribe(() => heard.push('off'))
  off()
  r.reconnect.frames.subscribe(() => { throw new Error('ui bug') })
  r.reconnect.frames.subscribe(() => heard.push('on'))
  r.hooks.onEvent({ type: 'push', gen: 1, frame: { event: 'session.resync', session_id: 's', revision: 4 } })
  r.hooks.onEvent({ type: 'log', message: 'reconnect: authenticated locked=false' })
  assert.deepEqual(heard, ['on'])
  assert.deepEqual(r.console, ['reconnect: authenticated locked=false'])
  assert.ok(r.reconnect.log.lines().some(line => line.includes('push session.resync rev=4')))
})

test('the existing Reconnect members are unchanged', async () => {
  const r = await rig()
  assert.deepEqual(Object.keys(r.reconnect).sort(), ['dispose', 'frames', 'log', 'manager'])
})
