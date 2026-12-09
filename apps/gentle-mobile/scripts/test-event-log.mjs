import assert from 'node:assert/strict'
import { test } from 'node:test'

const { createEventLog, describeEvent, LOG_CAPACITY } = await import('../src/event-log.ts')

const clock = (start = Date.UTC(2026, 11, 9, 12, 0, 0)) => {
  let t = start
  return { now: () => t, tick: ms => { t += ms } }
}

test('lines keep their order and carry a UTC time', () => {
  const c = clock()
  const log = createEventLog(undefined, c.now)
  log.push('first')
  c.tick(61_000)
  log.push('second')
  assert.deepEqual(log.lines(), ['12:00:00 first', '12:01:01 second'])
})

test('the log keeps the last 200 lines', () => {
  assert.equal(LOG_CAPACITY, 200)
  const log = createEventLog(undefined, clock().now)
  for (let i = 0; i < 250; i++) log.push(`n${i}`)
  const lines = log.lines()
  assert.equal(lines.length, 200)
  assert.equal(lines[0], '12:00:00 n50')
  assert.equal(lines[199], '12:00:00 n249')
})

test('a smaller capacity is honoured', () => {
  const log = createEventLog(3, clock().now)
  for (let i = 0; i < 5; i++) log.push(`n${i}`)
  assert.deepEqual(log.lines(), ['12:00:00 n2', '12:00:00 n3', '12:00:00 n4'])
})

test('newlines and control characters become spaces and a long message is cut', () => {
  const log = createEventLog(undefined, clock().now)
  log.push('a\nb\r\nc\u0000d\te')
  log.push('x'.repeat(500))
  const [one, two] = log.lines()
  assert.equal(one, '12:00:00 a b  c d e')
  assert.equal(two.length, '12:00:00 '.length + 160)
})

test('lines is the same array until the next push', () => {
  const log = createEventLog(undefined, clock().now)
  log.push('a')
  const before = log.lines()
  assert.equal(log.lines(), before)
  log.push('b')
  assert.notEqual(log.lines(), before)
  assert.deepEqual(before, ['12:00:00 a'], 'an earlier snapshot is not changed')
})

test('subscribers hear every push until they unsubscribe', () => {
  const log = createEventLog(undefined, clock().now)
  let heard = 0
  const off = log.subscribe(() => { heard++ })
  log.push('a'); log.push('b')
  off()
  log.push('c')
  assert.equal(heard, 2)
})

test('describeEvent names a reset, a log line and a push without any frame content', () => {
  assert.equal(describeEvent({ type: 'reset', gen: 4 }), 'new connection (generation 4)')
  assert.equal(describeEvent({ type: 'log', message: 'reconnect: authenticated locked=true' }), 'reconnect: authenticated locked=true')
  assert.equal(describeEvent({ type: 'push', gen: 1, frame: { event: 'session.resync', revision: 7, snapshot: { text: 'SECRET' } } }), 'push session.resync rev=7')
  assert.equal(describeEvent({ type: 'push', gen: 1, frame: { event: 'session.event' } }), 'push session.event')
})

test('describeEvent skips keepalives and never prints an odd event name', () => {
  assert.equal(describeEvent({ type: 'push', gen: 1, frame: { event: 'keepalive' } }), null)
  assert.equal(describeEvent({ type: 'push', gen: 1, frame: { event: 'bad name SECRET\n', revision: 'x' } }), 'push ?')
  assert.equal(describeEvent({ type: 'push', gen: 1, frame: { event: 'session.event', revision: -1 } }), 'push session.event')
})
