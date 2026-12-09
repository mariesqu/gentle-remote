import assert from 'node:assert/strict'
import { test } from 'node:test'

const { createConnectionService, CONNECTED_TEXT, RECONNECTING_TEXT, SERVICE_TITLE } = await import('../src/connection-service.ts')
const { createKeepAlive, KEEP_ALIVE_TASK } = await import('../src/keep-alive.ts')

/** A fake native service: `running` can be flipped by the test (the system stopped it), and `foreground`
 * false makes a start fail the way Android refuses one from the background. */
function rig(overrides = {}) {
  const r = { calls: [], logs: [], asked: 0, native: { running: false, foreground: true } }
  r.deps = {
    start: (title, text) => {
      if (!r.native.foreground) throw new Error('not allowed from the background')
      r.native.running = true
      r.calls.push(['start', title, text])
    },
    update: text => {
      if (!r.native.running) return false
      r.calls.push(['update', text])
      return true
    },
    isRunning: () => r.native.running,
    stop: () => { r.native.running = false; r.calls.push(['stop']) },
    requestPermission: async () => { r.asked++ },
    log: message => r.logs.push(message),
    ...overrides,
  }
  r.s = createConnectionService(r.deps)
  return r
}
const flush = () => new Promise(resolve => setImmediate(resolve))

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

test('a text change updates the running notification and never starts the service again', async () => {
  const r = rig()
  await r.s.update(['connecting'])
  await r.s.update(['ready'])
  await r.s.update(['ready'])
  await r.s.update(['backoff', 'ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['update', CONNECTED_TEXT]])
  await r.s.update(['backoff'])
  assert.deepEqual(r.calls.at(-1), ['update', RECONNECTING_TEXT], 'back to reconnecting')
  assert.equal(r.calls.filter(c => c[0] === 'start').length, 1)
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
  const r = rig()
  r.native.foreground = false
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [])
  assert.deepEqual(r.logs, ['connection service: start failed'])
  r.native.foreground = true
  await r.s.update(['ready', 'ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, CONNECTED_TEXT]])
})

test('a stop that arrives while the permission is pending wins: the service never starts', async () => {
  let release
  const r = rig({ requestPermission: () => new Promise(resolve => { release = resolve }) })
  const first = r.s.update(['connecting'])
  await flush()
  const second = r.s.update(['stopped'])
  release()
  await Promise.all([first, second])
  assert.deepEqual(r.calls, [])
})

test('a stop failure is logged and the next change tries again', async () => {
  let fail = true
  const r = rig({ stop: () => { if (fail) throw new Error('x'); r.native.running = false; r.calls.push(['stop']) } })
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

test('a service the system stopped is started again at the next update', async () => {
  let clock = 1_000
  const r = rig({ now: () => clock })
  await r.s.update(['ready'])
  r.native.running = false
  clock += 11_000 // past the window in which a start may still be on its way
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, CONNECTED_TEXT], ['start', SERVICE_TITLE, CONNECTED_TEXT]])
})

test('reconcile starts a dead service that is still wanted, and does nothing when all is as wanted', async () => {
  const r = rig()
  await r.s.update(['backoff'])
  await r.s.reconcile()
  assert.equal(r.calls.length, 1, 'running: nothing to do')
  r.native.running = false
  r.native.foreground = false
  await r.s.reconcile()
  assert.deepEqual(r.logs, ['connection service: start failed'], 'from the background the start is refused and logged')
  r.native.foreground = true
  await r.s.reconcile()
  assert.deepEqual(r.calls.at(-1), ['start', SERVICE_TITLE, RECONNECTING_TEXT])
  assert.equal(r.native.running, true)
})

test('a failed update (the service is not there) falls back to a start', async () => {
  const r = rig()
  await r.s.update(['connecting'])
  r.deps.isRunning = () => true // the flag still says running, but the update finds no service
  r.native.running = false
  await r.s.update(['ready'])
  assert.deepEqual(r.calls.at(-1), ['start', SERVICE_TITLE, CONNECTED_TEXT])
})

test('reconcile stops a stray service that nothing wants; with nothing running it does nothing', async () => {
  const r = rig()
  await r.s.reconcile()
  assert.deepEqual(r.calls, [])
  r.native.running = true
  await r.s.reconcile()
  assert.deepEqual(r.calls, [['stop']])
})

test('an unreadable running flag is treated as unknown and does not wedge anything', async () => {
  const r = rig({ isRunning: () => { throw new Error('native gone') } })
  await r.s.update(['connecting'])
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['update', CONNECTED_TEXT]])
  await r.s.update(['idle'])
  assert.deepEqual(r.calls.at(-1), ['stop'])
})

test('a throwing permission request or log sink never wedges later updates', async () => {
  const a = rig({ requestPermission: () => { throw new Error('sync throw') } })
  await a.s.update(['ready'])
  assert.deepEqual(a.calls, [['start', SERVICE_TITLE, CONNECTED_TEXT]])

  const b = rig({ log: () => { throw new Error('log sink') } })
  b.native.foreground = false
  await b.s.update(['ready'])
  b.native.foreground = true
  await b.s.update(['ready', 'ready'])
  assert.deepEqual(b.calls, [['start', SERVICE_TITLE, CONNECTED_TEXT]])
  await b.s.update(['idle'])
  assert.deepEqual(b.calls.at(-1), ['stop'])
})

/** A fake whose native service only starts running later, as Android does: `startForegroundService`
 * returns at once and `onCreate` runs on the main thread afterwards. */
function slowRig(overrides = {}) {
  const r = { calls: [], logs: [], clock: 1_000, native: { running: false, created: [] } }
  r.deps = {
    start: (title, text) => {
      r.calls.push(['start', title, text])
      if (r.native.neverStarts) return
      setImmediate(() => { r.native.running = true })
    },
    update: text => { if (!r.native.running) return false; r.calls.push(['update', text]); return true },
    isRunning: () => r.native.running,
    stop: () => { r.calls.push(['stop']); r.native.running = false; r.native.stopped = true },
    log: message => r.logs.push(message),
    now: () => r.clock,
    ...overrides,
  }
  r.s = createConnectionService(r.deps)
  return r
}

test('a stop right after a start that is not running yet is still sent', async () => {
  const r = slowRig()
  await r.s.update(['connecting'])
  assert.equal(r.native.running, false, 'native has not created the service yet')
  await r.s.dispose()
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['stop']])
})

test('an update with no live controller right after a start also stops the pending service', async () => {
  const r = slowRig()
  await r.s.update(['connecting'])
  await r.s.update(['idle', 'stopped'])
  assert.deepEqual(r.calls.map(c => c[0]), ['start', 'stop'])
})

test('a pending start is not started a second time for the same wish', async () => {
  const r = slowRig()
  await r.s.update(['connecting'])
  await r.s.update(['connecting'])
  await r.s.reconcile()
  assert.deepEqual(r.calls.map(c => c[0]), ['start'])
  await flush()
  assert.equal(r.native.running, true)
  await r.s.update(['ready'])
  assert.deepEqual(r.calls.at(-1), ['update', CONNECTED_TEXT])
})

test('a text change while the start is pending sends a new start carrying the new text', async () => {
  const r = slowRig()
  await r.s.update(['connecting'])
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['start', SERVICE_TITLE, CONNECTED_TEXT]])
})

test('a start that never produced a running service is retried once the pending window passed', async () => {
  const r = slowRig()
  r.native.neverStarts = true
  await r.s.update(['connecting'])
  r.clock += 5_000
  await r.s.reconcile()
  assert.equal(r.calls.filter(c => c[0] === 'start').length, 1, 'still within the window')
  r.clock += 6_000
  await r.s.reconcile()
  assert.equal(r.calls.filter(c => c[0] === 'start').length, 2, 'the window passed: start again')
})

test('a pending start that never arrives is stopped when nothing is wanted any more, once, then forgotten', async () => {
  const r = slowRig()
  r.native.neverStarts = true
  await r.s.update(['connecting'])
  await r.s.update(['idle'])
  await r.s.update(['idle'])
  assert.deepEqual(r.calls.map(c => c[0]), ['start', 'stop'])
})

test('the keep-alive task stays pending until released, and a new task releases the old one', async () => {
  assert.equal(KEEP_ALIVE_TASK, 'GentleRemoteKeepAlive')
  const keep = createKeepAlive()
  let first = 'pending', second = 'pending'
  void keep.taskProvider()({}).then(() => { first = 'done' })
  await flush()
  assert.equal(first, 'pending')
  void keep.taskProvider()({}).then(() => { second = 'done' })
  await flush()
  assert.equal(first, 'done', 'a second task frees the first')
  assert.equal(second, 'pending')
  keep.release()
  await flush()
  assert.equal(second, 'done')
  keep.release()
})

test('a throwing update call falls back to a start', async () => {
  const r = rig({ update: () => { throw new Error('boom') } })
  await r.s.update(['connecting'])
  await r.s.update(['ready'])
  assert.deepEqual(r.calls, [['start', SERVICE_TITLE, RECONNECTING_TEXT], ['start', SERVICE_TITLE, CONNECTED_TEXT]])
  assert.deepEqual(r.logs, [])
})
