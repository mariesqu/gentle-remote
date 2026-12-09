import assert from 'node:assert/strict'
import { test } from 'node:test'

const { createConnectionService, CONNECTED_TEXT, RECONNECTING_TEXT, SERVICE_TITLE } = await import('../src/connection-service.ts')

function rig(overrides = {}) {
  const r = { calls: [], logs: [], asked: 0 }
  r.deps = {
    start: (title, text) => { r.calls.push(['start', title, text]) },
    stop: () => { r.calls.push(['stop']) },
    requestPermission: async () => { r.asked++ },
    log: message => r.logs.push(message),
    ...overrides,
  }
  r.s = createConnectionService(r.deps)
  return r
}

test('the notification text is fixed and names no session', () => {
  assert.equal(SERVICE_TITLE, 'Gentle Mobile')
  assert.equal(CONNECTED_TEXT, 'Connected to your Mac')
  assert.equal(RECONNECTING_TEXT, 'Reconnecting to your Mac')
})

test('idle and stopped controllers do not start the service', async () => {
  const r = rig()
  await r.s.update([])
  await r.s.update(['idle', 'stopped'])
  assert.deepEqual(r.calls, [])
  assert.equal(r.asked, 0)
})

test('the first live controller asks for the notification permission once and starts the service', async () => {
  const r = rig()
  await r.s.update(['connecting'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT]])
  assert.equal(r.asked, 1)
})

test('ready changes the text, an unchanged state does not start again', async () => {
  const r = rig()
  await r.s.update(['connecting'])
  await r.s.update(['ready'])
  await r.s.update(['ready'])
  await r.s.update(['backoff', 'ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['start', SERVICE_TITLE, CONNECTED_TEXT]])
  await r.s.update(['backoff'])
  assert.deepEqual(r.calls.at(-1), ['start', SERVICE_TITLE, RECONNECTING_TEXT], 'back to reconnecting')
})

test('the service keeps running through a backoff and stops once, when none is live', async () => {
  const r = rig()
  await r.s.update(['ready'])
  await r.s.update(['backoff'])
  assert.ok(!r.calls.some(c => c[0] === 'stop'))
  await r.s.update(['stopped'])
  await r.s.update(['idle'])
  assert.deepEqual(r.calls.filter(c => c[0] === 'stop'), [['stop']])
})

test('the permission is asked only once across restarts, and a refusal does not block the service', async () => {
  const r = rig({ requestPermission: async () => { throw new Error('denied') } })
  await r.s.update(['ready'])
  await r.s.update(['idle'])
  await r.s.update(['ready'])
  assert.equal(r.calls.filter(c => c[0] === 'start').length, 2)
  assert.equal(r.logs.length, 0, 'no log line carries the refusal')
  const q = rig()
  await q.s.update(['ready']); await q.s.update(['idle']); await q.s.update(['ready'])
  assert.equal(q.asked, 1)
})

test('a failed start is logged without its message and retried on the next change', async () => {
  let fail = true
  const r = rig({ start: (title, text) => { if (fail) throw new Error('secret detail'); r.calls.push(['start', title, text]) } })
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [])
  assert.deepEqual(r.logs, ['connection service: start failed'])
  fail = false
  await r.s.update(['ready', 'ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, CONNECTED_TEXT]])
})

test('a stop that arrives while the permission is pending wins: the service never starts', async () => {
  let release
  const r = rig({ requestPermission: () => new Promise(resolve => { release = resolve }) })
  const first = r.s.update(['connecting'])
  await new Promise(resolve => setImmediate(resolve))
  const second = r.s.update(['stopped'])
  release()
  await Promise.all([first, second])
  assert.deepEqual(r.calls, [])
})

test('a stop failure is logged and the next change tries again', async () => {
  let fail = true
  const r = rig({ stop: () => { if (fail) throw new Error('x'); r.calls.push(['stop']) } })
  await r.s.update(['ready'])
  await r.s.update(['idle'])
  assert.deepEqual(r.logs, ['connection service: stop failed'])
  fail = false
  await r.s.update(['idle'])
  assert.deepEqual(r.calls.filter(c => c[0] === 'stop'), [['stop']])
})

test('dispose stops a running service and forgets the controllers', async () => {
  const r = rig()
  await r.s.update(['ready'])
  await r.s.dispose()
  assert.deepEqual(r.calls.filter(c => c[0] === 'stop'), [['stop']])
  await r.s.dispose()
  assert.equal(r.calls.filter(c => c[0] === 'stop').length, 1, 'only when running')
})
