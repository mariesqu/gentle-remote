import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { createDraftStore } = await import('../src/ui/draft-store.ts')
const { blockedReason } = await import('../src/ui/composer-gate.ts')

const live = { status: 'live', epoch: 'e', revision: 5, working: false, questionOpen: false }

test('the gate: a live idle session with a known epoch and revision may send', () => {
  assert.equal(blockedReason(live), null)
  assert.equal(blockedReason({ ...live, working: null }), null, 'an unknown working flag is left to the host')
})

test('the gate says why it blocks: not live, no epoch or revision, a question open, working', () => {
  for (const status of ['waiting', 'reconnecting', 'ended']) assert.match(blockedReason({ ...live, status }), /live/, status)
  assert.match(blockedReason({ ...live, epoch: null }), /live/)
  assert.match(blockedReason({ ...live, revision: null }), /live/)
  assert.match(blockedReason({ ...live, questionOpen: true }), /question/)
  assert.match(blockedReason({ ...live, working: true }), /working/)
  assert.match(blockedReason({ ...live, questionOpen: true, working: true }), /question/, 'the question comes first')
})

// ---- the draft store

const ctx = { conn: 'c1', sessionId: 's1' }
const target = { epoch: 'e', revision: 5 }
function rig(send) {
  const r = { calls: [] }
  r.store = createDraftStore({ send: async (...args) => { r.calls.push(args); return send(...args) } })
  return r
}

test('a draft is kept per scope and starts empty', () => {
  const r = rig(async () => ({ sent: true, message: 'Sent' }))
  assert.deepEqual(r.store.get('a'), { text: '', sending: false, note: null })
  r.store.setText('a', 'hello')
  r.store.setText('b', 'other')
  assert.equal(r.store.get('a').text, 'hello')
  assert.equal(r.store.get('b').text, 'other')
  assert.equal(r.store.get('a'), r.store.get('a'), 'the same snapshot until something changes')
})

test('a send keeps the text while it is out, then clears it on Sent and keeps the outcome', async () => {
  const r = rig(async () => ({ sent: true, message: 'Sent' }))
  r.store.setText('a', 'hello')
  const done = r.store.send('a', ctx, target)
  assert.deepEqual(r.store.get('a'), { text: 'hello', sending: true, note: null })
  await done
  assert.deepEqual(r.store.get('a'), { text: '', sending: false, note: 'Sent' })
  assert.deepEqual(r.calls[0], [ctx, target, 'hello'])
})

test('a refusal keeps the text and says why', async () => {
  const r = rig(async () => ({ sent: false, message: 'The Mac is busy, try again when it\'s idle' }))
  r.store.setText('a', 'hello')
  await r.store.send('a', ctx, target)
  assert.deepEqual(r.store.get('a'), { text: 'hello', sending: false, note: 'The Mac is busy, try again when it\'s idle' })
})

test('the outcome reaches a listener that subscribed after the send began (a remounted composer)', async () => {
  let release
  const r = rig(() => new Promise(resolve => { release = () => resolve({ sent: true, message: 'Sent' }) }))
  r.store.setText('a', 'hello')
  const first = []
  const off = r.store.subscribe('a', () => first.push(r.store.get('a')))
  const done = r.store.send('a', ctx, target)
  off() // the first composer unmounts: the connection dropped
  const second = []
  r.store.subscribe('a', () => second.push(r.store.get('a')))
  assert.deepEqual(r.store.get('a'), { text: 'hello', sending: true, note: null }, 'a remount sees the send in flight and the same text')
  release()
  await done
  assert.equal(first.length, 1)
  assert.deepEqual(second.at(-1), { text: '', sending: false, note: 'Sent' })
})

test('typing clears the old outcome; a second send while one is out does nothing', async () => {
  let release
  const r = rig(() => new Promise(resolve => { release = () => resolve({ sent: false, message: 'x' }) }))
  r.store.setText('a', 'hello')
  const done = r.store.send('a', ctx, target)
  await r.store.send('a', ctx, target)
  r.store.setText('a', 'changed while sending')
  assert.equal(r.store.get('a').text, 'hello', 'the box is locked while a send is out')
  release()
  await done
  assert.equal(r.calls.length, 1)
  assert.equal(r.store.get('a').note, 'x')
  r.store.setText('a', 'hello!')
  assert.equal(r.store.get('a').note, null)
})

test('a send that throws ends as a short failure, never stuck sending', async () => {
  const r = rig(async () => { throw new Error('boom') })
  r.store.setText('a', 'hello')
  await r.store.send('a', ctx, target)
  const d = r.store.get('a')
  assert.equal(d.sending, false)
  assert.equal(d.text, 'hello')
  assert.match(d.note, /Could not reach your Mac/)
})
