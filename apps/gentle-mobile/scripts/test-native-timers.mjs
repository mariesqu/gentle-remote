import assert from 'node:assert/strict'
import { test } from 'node:test'

const { createTimers, setTimer, emitNativeTick, monotonicNow, createTickWatch } = await import('../src/native-timers.ts')

/** Replace `performance` (a monotonic clock) and the wall clock for one body; both are restored after. */
async function withClocks(body) {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'performance')
  const wallNow = Date.now
  const clocks = { mono: 5000, wall: 1_700_000_000_000 }
  Object.defineProperty(globalThis, 'performance', { value: { now: () => clocks.mono }, configurable: true, writable: true })
  Date.now = () => clocks.wall
  try { await body(clocks) } finally {
    Date.now = wallNow
    if (original) Object.defineProperty(globalThis, 'performance', original)
    else delete globalThis.performance
  }
}

/** A host with a fake clock, a JS timer queue that only fires when told to, and a tick source. */
function host() {
  const h = { time: 1000, js: new Map(), nextId: 1, listeners: new Set(), subscribes: 0, unsubscribes: 0 }
  h.now = () => h.time
  h.setTimeout = (fn, ms) => { const id = h.nextId++; h.js.set(id, { fn, at: h.time + ms }); return id }
  h.clearTimeout = id => { h.js.delete(id) }
  h.onTick = listener => {
    h.subscribes++
    h.listeners.add(listener)
    return () => { h.unsubscribes++; h.listeners.delete(listener) }
  }
  // The normal JS path: time moves and every JS timer that is due fires.
  h.advanceJs = ms => {
    h.time += ms
    for (const [id, t] of [...h.js]) if (t.at <= h.time) { h.js.delete(id); t.fn() }
  }
  // Only the clock moves (the JS timers are frozen); a native tick follows.
  h.advanceFrozen = ms => { h.time += ms }
  h.tick = () => { for (const l of [...h.listeners]) l() }
  return h
}

test('a timer fires once on the normal JS path', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  setTimer(() => fired++, 500)
  h.advanceJs(499)
  assert.equal(fired, 0)
  h.advanceJs(1)
  assert.equal(fired, 1)
  h.advanceJs(5000); h.tick()
  assert.equal(fired, 1)
})

test('with the JS timers frozen, a native tick fires a due timer', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  setTimer(() => fired++, 500)
  h.advanceFrozen(499); h.tick()
  assert.equal(fired, 0, 'not due yet')
  h.advanceFrozen(1); h.tick()
  assert.equal(fired, 1)
})

test('a timer that fired on a tick does not fire again when the frozen JS timer thaws', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  setTimer(() => fired++, 500)
  h.advanceFrozen(600); h.tick()
  assert.equal(fired, 1)
  assert.equal(h.js.size, 0, 'the JS timer was cleared')
  h.advanceJs(1)
  assert.equal(fired, 1)
})

test('a timer that fired on the JS path is not fired again by a later tick', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  setTimer(() => fired++, 100)
  h.advanceJs(100)
  h.tick(); h.tick()
  assert.equal(fired, 1)
})

test('cancel stops both paths and clears the JS timer; cancelling twice is harmless', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  const cancel = setTimer(() => fired++, 100)
  cancel(); cancel()
  assert.equal(h.js.size, 0)
  h.advanceJs(1000); h.tick()
  assert.equal(fired, 0)
})

test('several timers fire in due order on one tick, and only the due ones', () => {
  const h = host(), { setTimer } = createTimers(h)
  const order = []
  setTimer(() => order.push('c'), 300)
  setTimer(() => order.push('a'), 100)
  setTimer(() => order.push('b'), 200)
  setTimer(() => order.push('late'), 5000)
  h.advanceFrozen(350); h.tick()
  assert.deepEqual(order, ['a', 'b', 'c'])
})

test('a throwing callback does not stop the other due timers', () => {
  const h = host(), { setTimer } = createTimers(h)
  const order = []
  setTimer(() => { throw new Error('boom') }, 100)
  setTimer(() => order.push('ok'), 100)
  h.advanceFrozen(100)
  assert.doesNotThrow(() => h.tick())
  assert.deepEqual(order, ['ok'])
})

test('a timer set from a callback waits for its own delay', () => {
  const h = host(), { setTimer } = createTimers(h)
  const order = []
  setTimer(() => { order.push('first'); setTimer(() => order.push('second'), 100) }, 100)
  h.advanceFrozen(100); h.tick()
  assert.deepEqual(order, ['first'])
  h.advanceFrozen(100); h.tick()
  assert.deepEqual(order, ['first', 'second'])
})

test('it listens for ticks only while a timer is pending', () => {
  const h = host(), { setTimer } = createTimers(h)
  assert.equal(h.listeners.size, 0)
  const cancel = setTimer(() => {}, 100)
  setTimer(() => {}, 200)
  assert.equal(h.listeners.size, 1)
  assert.equal(h.subscribes, 1)
  cancel()
  assert.equal(h.listeners.size, 1)
  h.advanceJs(200)
  assert.equal(h.listeners.size, 0)
  assert.equal(h.unsubscribes, 1)
})

test('a zero or negative delay is due at once', () => {
  const h = host(), { setTimer } = createTimers(h)
  let fired = 0
  setTimer(() => fired++, 0)
  setTimer(() => fired++, -50)
  h.tick()
  assert.equal(fired, 2)
})

test('the default timers run on the global setTimeout and on emitNativeTick', async () => {
  const real = globalThis.setTimeout
  const queued = []
  globalThis.setTimeout = fn => { queued.push(fn); return queued.length }
  try {
    let viaJs = 0, viaTick = 0
    setTimer(() => viaJs++, 10)
    queued.shift()()
    assert.equal(viaJs, 1)
    setTimer(() => viaTick++, 0)
    emitNativeTick()
    assert.equal(viaTick, 1)
    emitNativeTick()
    assert.equal(viaTick, 1)
  } finally { globalThis.setTimeout = real }
})

test('the default timers compare due times on the monotonic clock: a wall-clock step changes nothing', async () => {
  const real = globalThis.setTimeout
  globalThis.setTimeout = () => 0 // the JS path is frozen: only ticks fire
  try {
    await withClocks(clocks => {
      let fired = 0
      setTimer(() => fired++, 500)
      clocks.wall += 3_600_000; clocks.mono += 100 // the wall clock jumps forward an hour
      emitNativeTick()
      assert.equal(fired, 0, 'a forward wall-clock step must not fire it early')
      clocks.wall -= 7_200_000; clocks.mono += 399 // and back two hours
      emitNativeTick()
      assert.equal(fired, 0, 'a backward step must not delay or fire it')
      clocks.mono += 1
      emitNativeTick()
      assert.equal(fired, 1, 'it fires when the monotonic clock reaches the due time')
    })
  } finally { globalThis.setTimeout = real }
})

test('monotonicNow is performance.now when there is one and the wall clock when there is not', async () => {
  await withClocks(clocks => {
    assert.equal(monotonicNow(), 5000)
    clocks.mono = 9000
    assert.equal(monotonicNow(), 9000)
    Object.defineProperty(globalThis, 'performance', { value: undefined, configurable: true, writable: true })
    assert.equal(monotonicNow(), clocks.wall)
  })
})

test('tick watch: silent while ticks arrive; logs once when they stop with the service running', () => {
  let t = 0
  const logs = []
  let running = true
  const watch = createTickWatch({ now: () => t, isRunning: () => running, log: m => logs.push(m) })
  for (let i = 0; i < 10; i++) { t += 1000; watch.tick(); watch.check() }
  assert.deepEqual(logs, [])
  t += 5000; watch.check()
  assert.deepEqual(logs, [], 'exactly 5 s is not yet more than 5 s')
  t += 1; watch.check()
  assert.equal(logs.length, 1)
  assert.match(logs[0], /^connection service: no tick for \d+ s while running$/)
  t += 60_000; watch.check(); watch.check()
  assert.equal(logs.length, 1, 'logged once')
  watch.tick()
  t += 6000; watch.check()
  assert.equal(logs.length, 2, 'a tick re-arms the warning')
})

test('tick watch: a service that is not running never warns, and its window starts when it starts', () => {
  let t = 0
  const logs = []
  let running = false
  const watch = createTickWatch({ now: () => t, isRunning: () => running, log: m => logs.push(m) })
  t += 60_000; watch.check()
  running = true
  t += 1000; watch.check()
  assert.deepEqual(logs, [], 'the first running check starts the window')
  t += 6000; watch.check()
  assert.equal(logs.length, 1)
})

test('tick watch: a failing isRunning or log never throws', () => {
  let t = 0
  const watch = createTickWatch({ now: () => t, isRunning: () => { throw new Error('x') }, log: () => { throw new Error('y') } })
  t += 60_000
  assert.doesNotThrow(() => watch.check())
  const loud = createTickWatch({ now: () => t, isRunning: () => true, log: () => { throw new Error('y') } })
  t += 60_000
  assert.doesNotThrow(() => loud.check())
})
