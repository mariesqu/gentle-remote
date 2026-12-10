import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { emptyFeed, applyFrame, resetFeed } = await import('../src/ui/feed.ts')
const { createFeedStore } = await import('../src/ui/feed-store.ts')
const { parseApproval, pending, endedNote, noteFor, visibleNote, REQUEST_EXPIRED } = await import('../src/ui/approvals.ts')
const { approvalDigest } = await import('../src/phone-request.ts')

const v = JSON.parse(readFileSync(new URL('../../../docs/vectors/phone-requests.json', import.meta.url)))
const vec = name => v.valid.find(x => x.content?.request_id === name)
const tool = vec('req-tool-1')
const ask = vec('req-ask-1')

const resync = (rev, epoch = 'e1') => ({ event: 'session.resync', session_id: 's1', epoch, revision: rev, snapshot: {} })
const ev = (rev, kind, data) => ({ event: 'session.event', session_id: 's1', epoch: 'e1', revision: rev, payload: { kind, data } })
const wire = (vector, extra = {}) => ({
  request_id: vector.content.request_id, type: vector.content.type, ...(vector.content.tool ? { tool: vector.content.tool } : {}),
  title: vector.content.title, message: vector.content.message, ...(vector.content.options.length ? { options: vector.content.options } : {}),
  digest: vector.digest, host_nonce: v.host_nonce, expires: 1800000120, ...extra,
})
const run = (...frames) => frames.reduce(applyFrame, emptyFeed)

test('an approval event is kept with its epoch, event revision and verified digest', () => {
  const s = run(resync(10), ev(11, 'approval', wire(tool)))
  assert.equal(s.approvals.length, 1)
  assert.deepEqual(
    [s.approvals[0].requestId, s.approvals[0].kind, s.approvals[0].tool, s.approvals[0].epoch, s.approvals[0].revision, s.approvals[0].verified],
    ['req-tool-1', 'tool', 'bash', 'e1', 11, true])
  assert.equal(s.approvals[0].message, 'rm -rf build/')
  assert.equal(s.lines.length, 0, 'an approval is not a transcript line')
})

test('an ask_user approval verifies against its options', () => {
  const s = run(resync(0), ev(1, 'approval', wire(ask)))
  assert.deepEqual([s.approvals[0].kind, s.approvals[0].options, s.approvals[0].verified], ['ask_user', ['postgres', 'sqlite', 'none of these'], true])
})

test('a digest that does not match the displayed fields is kept but not verified', () => {
  const s = run(resync(0), ev(1, 'approval', wire(tool, { message: 'rm -rf /' })))
  assert.equal(s.approvals[0].verified, false)
  const flipped = run(resync(0), ev(1, 'approval', wire(tool, { digest: '0'.repeat(64) })))
  assert.equal(flipped.approvals[0].verified, false)
})

test('an event whose shape cannot be a request (kind, tool, options) is unverified, or dropped without an id', () => {
  const at = { epoch: 'e1', revision: 1 }
  assert.equal(parseApproval(wire(tool, { type: 'tool', options: ['x'] }), at).verified, false)
  assert.equal(parseApproval(wire(ask, { type: 'ask_user', options: [] }), at).verified, false)
  assert.equal(parseApproval(wire(tool, { tool: '' }), at).verified, false)
  assert.equal(parseApproval(wire(tool, { digest: 'ABC' }), at).verified, false)
  assert.equal(parseApproval(wire(tool, { host_nonce: 'zz' }), at).verified, false)
  assert.equal(parseApproval({ ...wire(tool), request_id: '' }, at), null)
  assert.equal(parseApproval('nope', at), null)
})

test('odd text is refused: control or format characters, or over the caps', () => {
  const at = { epoch: 'e1', revision: 1 }
  const base = { ...wire(tool) }
  // The digest is made over the odd text so only the phone's own rule can refuse it.
  const bytesToHex = a => Buffer.from(a).toString('hex')
  const odd = message => {
    const data = { ...base, message }
    data.digest = bytesToHex(approvalDigest({ requestId: data.request_id, kind: 'tool', tool: 'bash', title: data.title, message, options: [] }))
    return parseApproval(data, at)
  }
  assert.equal(odd('ls\n\tok').verified, true)
  assert.equal(odd('a\u0000b').verified, false)
  assert.equal(odd('a\u001bb').verified, false)
  assert.equal(odd('rm ‮-fr').verified, false)
  assert.equal(odd('a​b').verified, false)
  assert.equal(odd('a﻿b').verified, false)
  assert.equal(odd('x'.repeat(8192)).verified, true)
  assert.equal(odd('x'.repeat(8193)).verified, false)
  assert.equal(odd('é'.repeat(4097)).verified, false, 'the cap is in UTF-8 bytes')
})

test('approval_close removes only its request; an unknown id changes nothing', () => {
  const second = { ...wire(ask) }
  let s = run(resync(0), ev(1, 'approval', wire(tool)), ev(2, 'approval', second))
  assert.equal(s.approvals.length, 2)
  s = applyFrame(s, ev(3, 'approval_close', { request_id: 'nope', reason: 'expired' }))
  assert.equal(s.approvals.length, 2)
  s = applyFrame(s, ev(4, 'approval_close', { request_id: 'req-tool-1', reason: 'answered_here' }))
  assert.deepEqual(s.approvals.map(a => a.requestId), ['req-ask-1'])
  s = applyFrame(s, ev(5, 'approval_close', { request_id: 'req-ask-1', reason: 'resolved_remotely' }))
  assert.deepEqual(s.approvals, [])
})

test('a repeated request id keeps the first event', () => {
  const s = run(resync(0), ev(1, 'approval', wire(tool)), ev(2, 'approval', wire(tool, { message: 'other' })))
  assert.equal(s.approvals.length, 1)
  assert.equal(s.approvals[0].message, 'rm -rf build/')
})

test('pending hides a request from its expires second on', () => {
  const s = run(resync(0), ev(1, 'approval', wire(tool)))
  assert.equal(pending(s.approvals, 1800000120 * 1000 - 1).length, 1)
  assert.equal(pending(s.approvals, 1800000120 * 1000).length, 0)
})

test('a resync, a reset, an epoch change and a gap leave no stale approval to answer', () => {
  const live = run(resync(0), ev(1, 'approval', wire(tool)))
  assert.equal(applyFrame(live, resync(5)).approvals.length, 0)
  assert.equal(resetFeed(live).approvals.length, 0)
  const gap = applyFrame(live, ev(9, 'tool_execution', { phase: 'start', toolName: 'x', toolCallId: 'a' }))
  assert.equal(gap.needsResync, true)
  assert.equal(applyFrame(gap, resync(9)).approvals.length, 0)
})

test('a feed that is not live ignores an approval event', () => {
  assert.equal(applyFrame(emptyFeed, ev(1, 'approval', wire(tool))).approvals.length, 0)
})

function bus() {
  const listeners = new Set()
  return { subscribe: l => { listeners.add(l); return () => listeners.delete(l) }, push: (conn, frame) => { for (const l of listeners) l(conn, { type: 'push', gen: 1, frame }) } }
}

test('the store folds approvals per session', () => {
  const frames = bus()
  const store = createFeedStore(frames)
  frames.push('c1', resync(0))
  frames.push('c1', ev(1, 'approval', wire(tool)))
  assert.equal(store.get('c1', 's1').approvals.length, 1)
  assert.equal(store.get('c2', 's1').approvals.length, 0)
  store.dispose()
})

test('debug injection exists only when __DEV__ is true, and never moves the revision', () => {
  const frames = bus()
  const now = () => 1_800_000_000_000
  const store = createFeedStore(frames, { now })
  frames.push('c1', resync(7))
  const saved = globalThis.__DEV__
  try {
    globalThis.__DEV__ = false
    assert.equal(store.debugApproval('c1', 's1', 'tool'), false)
    assert.equal(store.get('c1', 's1').approvals.length, 0)
    delete globalThis.__DEV__
    assert.equal(store.debugApproval('c1', 's1', 'tool'), false, 'an unset __DEV__ is release')
    globalThis.__DEV__ = true
    assert.equal(store.debugApproval('c1', 's1', 'tool'), true)
    assert.equal(store.debugApproval('c1', 's1', 'ask_user'), true)
    assert.equal(store.debugApproval('c1', 'other', 'tool'), false, 'only a live feed')
  } finally { globalThis.__DEV__ = saved }
  const s = store.get('c1', 's1')
  assert.deepEqual(s.approvals.map(a => [a.kind, a.verified, a.revision, a.epoch]), [['tool', true, 7, 'e1'], ['ask_user', true, 7, 'e1']])
  assert.equal(s.approvals[0].expires, 1_800_000_120)
  assert.equal(s.revision, 7)
  frames.push('c1', ev(8, 'message', { phase: 'end', role: 'user', text: 'real event still applies' }))
  assert.equal(store.get('c1', 's1').lines.length, 1)
  store.dispose()
})

test('the approval note stays until a request with a NEW id appears, not when its own request closes', () => {
  const x = run(resync(0), ev(1, 'approval', wire(tool))).approvals
  assert.equal(visibleNote(null, x), null)
  const note = noteFor(REQUEST_EXPIRED, x) // set while X is still listed (it expired but was not closed yet)
  assert.equal(visibleNote(note, x), REQUEST_EXPIRED)
  assert.equal(visibleNote(note, []), REQUEST_EXPIRED, 'the Mac closing X afterwards does not clear it')
  const y = run(resync(0), ev(1, 'approval', wire(tool)), ev(2, 'approval', wire(ask))).approvals
  assert.equal(visibleNote(note, y), null, 'a new request id hides it')
  assert.equal(visibleNote(noteFor('Answered elsewhere', []), []), 'Answered elsewhere', 'set after the list emptied')
  assert.equal(visibleNote(noteFor('Answered elsewhere', []), x), null)
})

test('a request that was shown ends with a plain note: expired, or no longer open; none while it is open', () => {
  const s = run(resync(0), ev(1, 'approval', wire(tool)))
  const item = s.approvals[0]
  const before = 1800000120 * 1000 - 1
  assert.equal(endedNote(item, true, before), null)
  assert.equal(endedNote(item, true, before + 1), REQUEST_EXPIRED)
  assert.equal(endedNote(item, false, before + 1), REQUEST_EXPIRED, 'expired wins when both are true')
  assert.equal(endedNote(item, false, before), 'This request is no longer open.')
})

// A phone that subscribes after the request was raised gets it in the resync snapshot.
const snap = (...approvals) => ({ event: 'session.resync', session_id: 's1', epoch: 'e1', revision: 20, snapshot: { working: true, question_open: true, approvals } })

test('a resync whose snapshot carries an approval shows it, at the revision it was emitted at, and a close removes it', () => {
  const s = run(snap({ revision: 14, data: wire(tool) }))
  assert.deepEqual(s.approvals.map(a => [a.requestId, a.epoch, a.revision, a.verified]), [['req-tool-1', 'e1', 14, true]])
  const closed = applyFrame(s, ev(21, 'approval_close', { request_id: 'req-tool-1', reason: 'answered_here' }))
  assert.deepEqual(closed.approvals, [])
})

test('a resync seeds several approvals and applies the same digest check: a mismatch stays unverified', () => {
  const s = run(snap({ revision: 12, data: wire(tool) }, { revision: 13, data: wire(ask, { message: 'something else' }) }))
  assert.deepEqual(s.approvals.map(a => [a.requestId, a.revision, a.verified]), [['req-tool-1', 12, true], ['req-ask-1', 13, false]])
})

test('a resync without approvals, with an empty list or with junk entries clears the old ones and seeds nothing', () => {
  const had = run(snap({ revision: 14, data: wire(tool) }))
  assert.equal(had.approvals.length, 1)
  for (const next of [resync(30), snap(), snap(null, 'x', { revision: -1, data: wire(tool) }, { revision: 1.5, data: wire(tool) }, { revision: 2, data: 'no' }, { revision: 3, data: {} })]) {
    assert.deepEqual(applyFrame(had, next).approvals, [], JSON.stringify(next.snapshot))
  }
  assert.deepEqual(applyFrame(had, { ...resync(30), snapshot: { approvals: 'nope' } }).approvals, [])
})

test('a resync seeds at most 16 approvals', () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ revision: i + 1, data: wire(tool, { request_id: `r-${i}` }) }))
  assert.equal(run(snap(...many)).approvals.length, 16)
})

test('junk entries ahead of valid ones never take a seed slot', () => {
  const junk = Array.from({ length: 16 }, () => ({ revision: 'x', data: null }))
  const valid = Array.from({ length: 3 }, (_, i) => ({ revision: i + 1, data: wire(tool, { request_id: `v-${i}` }) }))
  assert.equal(run(snap(...junk, ...valid)).approvals.length, 3)
})
