import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { emptyFeed, applyFrame, resetFeed, MAX_LINES, MAX_BYTES, followOnLines, followOnScroll, unseen } = await import('../src/ui/feed.ts')
const { createFeedStore } = await import('../src/ui/feed-store.ts')

const resync = (rev, epoch = 'e1', snapshot = { working: true, question_open: false }) =>
  ({ event: 'session.resync', session_id: 's1', epoch, revision: rev, snapshot })
const ev = (rev, kind, data, epoch = 'e1') =>
  ({ event: 'session.event', session_id: 's1', epoch, revision: rev, payload: { kind, data } })
const run = (...frames) => frames.reduce(applyFrame, emptyFeed)
const texts = state => state.lines.map(l => l.text)

test('a new feed is empty and waiting', () => {
  assert.deepEqual([emptyFeed.status, emptyFeed.lines, emptyFeed.epoch, emptyFeed.revision], ['waiting', [], null, null])
})

test('the first resync goes live with the snapshot and no notice', () => {
  const s = run(resync(7))
  assert.deepEqual([s.status, s.epoch, s.revision, s.working, s.questionOpen, s.notice], ['live', 'e1', 7, true, false, null])
})

test('messages: user and assistant lines on phase end; start only advances the revision', () => {
  const s = run(resync(0), ev(1, 'message', { phase: 'start', role: 'user' }), ev(2, 'message', { phase: 'end', role: 'user', text: 'fix it' }),
    ev(3, 'message', { phase: 'end', role: 'assistant', text: 'done' }), ev(4, 'message', { phase: 'end', role: 'toolResult', text: 'x' }),
    ev(5, 'message', { phase: 'end', role: 'assistant', text: '' }))
  assert.deepEqual(s.lines.map(l => [l.kind, l.text]), [['user', 'fix it'], ['assistant', 'done'], ['message', 'x']])
  assert.equal(s.revision, 5)
})

test('a tool line starts running and the matching end settles it; an unmatched end adds a line', () => {
  let s = run(resync(0), ev(1, 'tool_execution', { phase: 'start', toolName: 'bash', toolCallId: 't1', args: 'ls -la' }))
  assert.deepEqual(s.lines.map(l => [l.kind, l.name, l.args, l.status]), [['tool', 'bash', 'ls -la', 'running']])
  s = applyFrame(s, ev(2, 'tool_execution', { phase: 'end', toolName: 'bash', toolCallId: 't1', isError: false }))
  assert.deepEqual(s.lines.map(l => l.status), ['done'])
  s = applyFrame(s, ev(3, 'tool_execution', { phase: 'end', toolName: 'edit', toolCallId: 't2', isError: true }))
  assert.deepEqual(s.lines.map(l => [l.name, l.status]), [['bash', 'done'], ['edit', 'error']])
})

test('agent and prompt events set the header flags, not lines', () => {
  let s = run(resync(0, 'e1', { working: false, question_open: false }), ev(1, 'agent', { state: 'start' }))
  assert.equal(s.working, true)
  s = applyFrame(s, ev(2, 'ui_prompt', { phase: 'start', kind: 'confirm', title: 'Run rm?' }))
  assert.deepEqual([s.questionOpen, s.prompt], [true, 'Run rm?'])
  s = applyFrame(s, ev(3, 'ui_prompt', { phase: 'end' }))
  assert.deepEqual([s.questionOpen, s.prompt], [false, null])
  s = applyFrame(applyFrame(s, ev(4, 'ui_prompt', { phase: 'start', kind: 'confirm', title: 'again' })), ev(5, 'agent', { state: 'settled' }))
  assert.deepEqual([s.working, s.questionOpen, s.prompt, s.lines.length], [false, false, null, 0])
})

test('session events and unknown kinds become quiet notes; an odd kind name is never shown', () => {
  const s = run(resync(0), ev(1, 'session', { phase: 'compact' }), ev(2, 'session', { phase: 'compact_failed' }), ev(3, 'session', { phase: 'tree' }),
    ev(4, 'novel_kind', {}), ev(5, 'No<script>', {}))
  assert.deepEqual(s.lines.map(l => [l.kind, l.text]), [
    ['note', 'The session was compacted.'], ['note', 'Compaction failed.'], ['note', 'The session tree changed.'],
    ['note', 'Event: novel_kind'], ['note', 'Event'],
  ])
})

test('a truncated event keeps the revision sequence and says the content was left out', () => {
  const s = run(resync(0), { event: 'session.event', session_id: 's1', epoch: 'e1', revision: 1, payload: null, truncated: true },
    ev(2, 'message', { phase: 'end', role: 'user', text: 'next' }))
  assert.deepEqual(s.lines.map(l => l.text), ['Content too large to show.', 'next'])
  assert.equal(s.revision, 2)
})

test('a duplicate or old revision changes nothing', () => {
  const s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a' }))
  assert.equal(applyFrame(s, ev(1, 'message', { phase: 'end', role: 'user', text: 'a' })), s)
  assert.equal(applyFrame(s, ev(0, 'message', { phase: 'end', role: 'user', text: 'old' })), s)
})

test('a gap waits for the host resync: the event is dropped, later ones too, then the resync reloads', () => {
  let s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a' }))
  s = applyFrame(s, ev(3, 'message', { phase: 'end', role: 'user', text: 'lost-gap' }))
  assert.deepEqual([s.needsResync, s.notice, s.lines.length], [true, 'Catching up with the Mac…', 1])
  s = applyFrame(s, ev(2, 'message', { phase: 'end', role: 'user', text: 'b' }))
  assert.equal(s.lines.length, 1)
  s = applyFrame(s, resync(9))
  assert.deepEqual([s.needsResync, s.revision, s.lines.length, s.notice, s.status], [false, 9, 0, 'Some lines were missed, so the view was reloaded.', 'live'])
})

test('an event of another epoch asks for a resync; a resync of a new epoch says the session restarted', () => {
  let s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a' }))
  s = applyFrame(s, ev(2, 'message', { phase: 'end', role: 'user', text: 'b' }, 'e2'))
  assert.equal(s.needsResync, true)
  s = applyFrame(s, resync(0, 'e2'))
  assert.deepEqual([s.epoch, s.lines.length, s.notice], ['e2', 0, 'The session restarted on your Mac, so earlier lines were cleared.'])
})

test('events before the first resync are ignored', () => {
  const s = applyFrame(emptyFeed, ev(1, 'message', { phase: 'end', role: 'user', text: 'early' }))
  assert.equal(s, emptyFeed)
})

test('session.ended marks the feed ended and keeps the lines; later events are ignored', () => {
  let s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a' }), { event: 'session.ended', session_id: 's1' })
  assert.deepEqual([s.status, s.lines.length], ['ended', 1])
  assert.equal(applyFrame(s, ev(2, 'message', { phase: 'end', role: 'user', text: 'b' })), s)
})

test('keepalive, unknown and malformed frames are ignored without throwing', () => {
  const s = run(resync(0))
  for (const frame of [
    { event: 'keepalive' }, { event: 'mystery' }, { event: 'session.resync' }, { event: 'session.resync', epoch: 3, revision: 1 },
    { event: 'session.event', epoch: 'e1', revision: 'x', payload: {} }, { event: 'session.event', epoch: 'e1', revision: 1, payload: 'str' },
    { event: 'session.event', epoch: 'e1', revision: 1.5, payload: { kind: 'message', data: {} } },
    { event: 'session.event', epoch: 'e1', revision: -1, payload: { kind: 'message', data: {} } },
  ]) assert.equal(applyFrame(s, frame), s, JSON.stringify(frame))
  const odd = applyFrame(s, ev(1, 'message', null))
  assert.equal(odd.revision, 1)
})

test('control characters are stripped and one line is cut at 2000 characters', () => {
  const s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a\u0007b\u001b[31mc\nd' + 'x'.repeat(3000) }))
  assert.ok(!/[\u0000-\u0008\u000b-\u001f]/.test(s.lines[0].text))
  assert.ok(s.lines[0].text.startsWith('a b [31mc\nd'))
  assert.equal(s.lines[0].text.length, 2000)
})

test('at most 300 lines are kept; the oldest go first and the feed says so', () => {
  let s = run(resync(0))
  for (let i = 1; i <= MAX_LINES + 50; i++) s = applyFrame(s, ev(i, 'message', { phase: 'end', role: 'user', text: 'm' + i }))
  assert.equal(s.lines.length, MAX_LINES)
  assert.deepEqual([s.dropped, texts(s)[0], texts(s).at(-1)], [true, 'm51', 'm350'])
})

test('the text kept stays under 256 KiB however long the lines are', () => {
  let s = run(resync(0))
  for (let i = 1; i <= 250; i++) s = applyFrame(s, ev(i, 'message', { phase: 'end', role: 'assistant', text: 'y'.repeat(2000) }))
  assert.equal(MAX_BYTES, 256 * 1024)
  assert.ok(s.lines.reduce((n, l) => n + l.text.length, 0) <= MAX_BYTES)
  assert.equal(s.dropped, true)
  assert.equal(s.lines.at(-1).id, 249)
})

test('a connection reset clears every line and waits; the next resync says it reconnected', () => {
  let s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'secret' }))
  s = resetFeed(s)
  assert.deepEqual([s.status, s.lines, s.revision], ['reconnecting', [], null])
  assert.equal(applyFrame(s, ev(2, 'message', { phase: 'end', role: 'user', text: 'x' })), s)
  s = applyFrame(s, resync(4))
  assert.deepEqual([s.status, s.notice, s.revision], ['live', 'Reconnected. Lines from before are not kept on this phone.', 4])
  assert.equal(resetFeed(emptyFeed).status, 'waiting')
})

test('line ids keep rising across a resync, so the follow counters stay valid', () => {
  let s = run(resync(0), ev(1, 'message', { phase: 'end', role: 'user', text: 'a' }), ev(2, 'message', { phase: 'end', role: 'user', text: 'b' }))
  s = applyFrame(s, resync(5))
  s = applyFrame(s, ev(6, 'message', { phase: 'end', role: 'user', text: 'c' }))
  assert.equal(s.lines[0].id, 2)
  assert.equal(s.nextId, 3)
})

test('follow: scrolling away pauses and counts new lines; reaching the bottom resumes', () => {
  let f = { following: true, seen: 0 }
  f = followOnLines(f, 3)
  assert.deepEqual(f, { following: true, seen: 3 })
  f = followOnScroll(f, false, 3)
  assert.deepEqual(f, { following: false, seen: 3 })
  f = followOnLines(f, 6)
  assert.equal(unseen(f, 6), 3)
  assert.equal(unseen(f, 2), 0)
  f = followOnScroll(f, true, 6)
  assert.deepEqual(f, { following: true, seen: 6 })
})

// ---- the store ----

function fakeBus() {
  const listeners = new Set()
  return { listeners, emit: (label, event) => [...listeners].forEach(l => l(label, event)), subscribe(l) { listeners.add(l); return () => listeners.delete(l) } }
}
const push = frame => ({ type: 'push', gen: 1, frame })

test('the store keeps one feed per Mac and session and tells its listeners', () => {
  const bus = fakeBus()
  const store = createFeedStore(bus)
  let told = 0
  store.subscribe(() => told++)
  assert.equal(store.get('Mac a', 's1'), emptyFeed)
  bus.emit('Mac a', push(resync(1)))
  bus.emit('Mac b', push(resync(2)))
  bus.emit('Mac a', push({ event: 'session.resync', session_id: 's2', epoch: 'e', revision: 3, snapshot: {} }))
  assert.deepEqual([store.get('Mac a', 's1').revision, store.get('Mac b', 's1').revision, store.get('Mac a', 's2').revision], [1, 2, 3])
  assert.equal(told, 3)
  bus.emit('Mac a', push({ event: 'keepalive' }))
  bus.emit('Mac a', { type: 'log', message: 'x' })
  assert.equal(told, 3)
})

test('a reset of one Mac clears its feeds only', () => {
  const bus = fakeBus()
  const store = createFeedStore(bus)
  bus.emit('Mac a', push(resync(1)))
  bus.emit('Mac b', push(resync(1)))
  bus.emit('Mac a', { type: 'reset', gen: 2 })
  assert.equal(store.get('Mac a', 's1').status, 'reconnecting')
  assert.equal(store.get('Mac b', 's1').status, 'live')
})

test('drop forgets a feed; dispose stops listening', () => {
  const bus = fakeBus()
  const store = createFeedStore(bus)
  bus.emit('Mac a', push(resync(1)))
  store.drop('Mac a', 's1')
  assert.equal(store.get('Mac a', 's1'), emptyFeed)
  store.dispose()
  assert.equal(bus.listeners.size, 0)
})

test('the store never keeps more than 16 feeds', () => {
  const bus = fakeBus()
  const store = createFeedStore(bus)
  for (let i = 0; i < 20; i++) bus.emit('Mac a', push({ event: 'session.resync', session_id: 'x' + i, epoch: 'e', revision: 1, snapshot: {} }))
  assert.equal(store.get('Mac a', 'x0'), emptyFeed)
  assert.equal(store.get('Mac a', 'x19').status, 'live')
  assert.equal(store.get('Mac a', 'x4').status, 'live')
})
