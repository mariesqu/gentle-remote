import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { createLinkInbox } = await import('../src/ui/link-inbox.ts')
const { initial, reduce, current } = await import('../src/ui/router.ts')

const LINK = 'gentle-remote://pair#offer'
const OTHER = 'gentle-remote://pair#second'

test('a pairing link received while ready is pending, with a counter', () => {
  const inbox = createLinkInbox()
  assert.equal(inbox.current(), null)
  assert.equal(inbox.receive(LINK, true), true)
  assert.deepEqual(inbox.current(), { link: LINK, seq: 1 })
})

test('anything that is not a pairing link is ignored', () => {
  const inbox = createLinkInbox()
  for (const url of ['https://example.com', 'gentle-remote://other', '', '   ']) assert.equal(inbox.receive(url, true), false, url)
  assert.equal(inbox.current(), null)
})

test('a link that arrives before the pending pairing keys are settled is held, then released once', () => {
  const inbox = createLinkInbox()
  assert.equal(inbox.receive(LINK, null), false)
  assert.equal(inbox.receive(LINK, false), false)
  assert.equal(inbox.current(), null)
  assert.equal(inbox.release(false), false)
  assert.equal(inbox.release(true), true)
  assert.deepEqual(inbox.current(), { link: LINK, seq: 1 })
  assert.equal(inbox.release(true), false)
})

test('take hands the link over once and clears it', () => {
  const inbox = createLinkInbox()
  inbox.receive(LINK, true)
  assert.equal(inbox.take(), LINK)
  assert.equal(inbox.take(), null)
  assert.equal(inbox.current(), null)
})

test('a newer link replaces one not yet taken, and a link after a take is new again', () => {
  const inbox = createLinkInbox()
  inbox.receive(LINK, true)
  inbox.receive(OTHER, true)
  assert.deepEqual(inbox.current(), { link: OTHER, seq: 2 })
  inbox.take()
  inbox.receive(OTHER, true)
  assert.deepEqual(inbox.current(), { link: OTHER, seq: 3 })
})

test('a link opens the pairing screen from home or from a session, once', () => {
  const session = { name: 'session', conn: 'c', sessionId: 's' }
  let stack = reduce(initial, { type: 'push', route: { name: 'pair' } })
  assert.deepEqual(stack, [{ name: 'home' }, { name: 'pair' }])
  assert.equal(reduce(stack, { type: 'push', route: { name: 'pair' } }), stack)
  stack = reduce(reduce(initial, { type: 'push', route: session }), { type: 'push', route: { name: 'pair' } })
  assert.equal(current(stack).name, 'pair')
  assert.deepEqual(reduce(stack, { type: 'pop' }).at(-1), session)
})
