import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { createHomeRefresh, HOME_REFRESH_MS, isForeground } = await import('../src/ui/home-refresh.ts')

const settle = () => new Promise(resolve => setImmediate(resolve))

function rig(macs = [{ conn: 'a', ready: true }]) {
  const r = { calls: [], intervals: [], macs, pending: [] }
  r.deps = {
    targets: () => r.macs.map(mac => ({
      conn: mac.conn,
      ready: () => mac.ready,
      refresh: () => {
        r.calls.push(mac.conn)
        if (mac.hold) return new Promise(resolve => r.pending.push(resolve))
        if (mac.fail) return Promise.reject(new Error('lost'))
        return Promise.resolve()
      },
    })),
    setEvery: (fn, ms) => { const h = { fn, ms, live: true }; r.intervals.push(h); return h },
    clearEvery: h => { h.live = false },
  }
  r.refresh = createHomeRefresh(r.deps)
  r.live = () => r.intervals.filter(i => i.live)
  r.tick = () => r.live().forEach(i => i.fn())
  return r
}

test('nothing runs until the home screen is visible; then one refresh now and a 10 s interval', async () => {
  const r = rig()
  assert.deepEqual([r.calls, r.live().length], [[], 0])
  r.refresh.setVisible(true)
  await settle()
  assert.deepEqual(r.calls, ['a'])
  assert.deepEqual(r.live().map(i => i.ms), [HOME_REFRESH_MS])
  assert.equal(HOME_REFRESH_MS, 10_000)
  r.tick()
  await settle()
  assert.deepEqual(r.calls, ['a', 'a'])
})

test('only Macs that are ready are refreshed, and the list of Macs is read at every tick', async () => {
  const r = rig([{ conn: 'a', ready: true }, { conn: 'b', ready: false }])
  r.refresh.setVisible(true)
  await settle()
  assert.deepEqual(r.calls, ['a'])
  r.macs.push({ conn: 'c', ready: true })
  r.macs[1].ready = true
  r.tick()
  await settle()
  assert.deepEqual(r.calls, ['a', 'a', 'b', 'c'])
})

test('leaving home stops the interval; coming back refreshes at once and starts a new one', async () => {
  const r = rig()
  r.refresh.setVisible(true)
  await settle()
  r.refresh.setVisible(false)
  assert.equal(r.live().length, 0)
  r.refresh.setVisible(true)
  await settle()
  assert.equal(r.calls.length, 2)
  assert.equal(r.live().length, 1)
})

test('the app going to the background stops it; back in the foreground refreshes at once', async () => {
  const r = rig()
  r.refresh.setVisible(true)
  await settle()
  r.refresh.setForeground(false)
  assert.equal(r.live().length, 0)
  r.refresh.setForeground(true)
  await settle()
  assert.equal(r.calls.length, 2)
  assert.equal(r.live().length, 1)
  assert.deepEqual(['active', 'background', 'inactive', 'unknown'].map(isForeground), [true, false, false, false])
})

test('foreground while another screen is open does not start refreshing', async () => {
  const r = rig()
  r.refresh.setForeground(false)
  r.refresh.setForeground(true)
  await settle()
  assert.deepEqual([r.calls.length, r.live().length], [0, 0])
})

test('setting the same state twice does not start a second interval or refresh twice', async () => {
  const r = rig()
  r.refresh.setVisible(true)
  r.refresh.setVisible(true)
  r.refresh.setForeground(true)
  await settle()
  assert.deepEqual([r.calls.length, r.intervals.length], [1, 1])
})

test('a refresh still in flight is not started again', async () => {
  const r = rig([{ conn: 'a', ready: true, hold: true }])
  r.refresh.setVisible(true)
  r.tick()
  r.tick()
  await settle()
  assert.equal(r.calls.length, 1)
  r.pending.forEach(resolve => resolve())
  await settle()
  r.tick()
  await settle()
  assert.equal(r.calls.length, 2)
})

test('a failing refresh is swallowed and the next tick tries again', async () => {
  const r = rig([{ conn: 'a', ready: true, fail: true }])
  r.refresh.setVisible(true)
  await settle()
  r.tick()
  await settle()
  assert.equal(r.calls.length, 2)
})

test('dispose stops the interval for good', async () => {
  const r = rig()
  r.refresh.setVisible(true)
  r.refresh.dispose()
  assert.equal(r.live().length, 0)
  r.refresh.setVisible(false)
  r.refresh.setVisible(true)
  r.refresh.setForeground(true)
  await settle()
  assert.equal(r.live().length, 0)
})
