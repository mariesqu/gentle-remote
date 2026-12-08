import assert from 'node:assert/strict'
import { test } from 'node:test'
import { linkGate, oneShot, pairingLinkFrom } from '../src/pairing-link.ts'

test('accepts pairing links, any scheme case, trimmed', () => {
  assert.equal(pairingLinkFrom('gentle-remote://pair?code=abc'), 'gentle-remote://pair?code=abc')
  assert.equal(pairingLinkFrom('GENTLE-REMOTE://pair?code=abc'), 'GENTLE-REMOTE://pair?code=abc')
  assert.equal(pairingLinkFrom('orca://pair?code=abc'), 'orca://pair?code=abc')
  assert.equal(pairingLinkFrom('  gentle-remote://pair?code=abc\n'), 'gentle-remote://pair?code=abc')
})

test('rejects everything that is not a pairing link', () => {
  for (const value of [
    'gentle-mobile://expo-development-client/?url=http%3A%2F%2Fx',
    'https://example.com/pair?code=abc',
    'gentle-remote://other?code=abc',
    'abcdef0123456789',
    '',
    '   ',
    'gentle-remote://pair?code=' + 'a'.repeat(129 * 1024 + 1),
  ]) assert.equal(pairingLinkFrom(value), null)
})

const link = 'gentle-remote://pair?code=abc'
const recovering = { ready: null, busy: false }
const idle = { ready: true, busy: false }

test('a link that arrives during launch recovery is held, then released once ready', () => {
  const gate = linkGate()
  assert.equal(gate.offer(link, recovering), null)
  assert.equal(gate.release(recovering), null)
  assert.equal(gate.release(idle), link)
  assert.equal(gate.release(idle), null)
})

test('a link is applied at once when ready and dropped while busy', () => {
  const gate = linkGate()
  assert.equal(gate.offer(link, idle), link)
  assert.equal(gate.offer(link, { ready: true, busy: true }), null)
  assert.equal(gate.offer('https://example.com', recovering), null)
  assert.equal(gate.release(idle), null)
  gate.offer(link, recovering)
  assert.equal(gate.release({ ready: true, busy: true }), null)
  assert.equal(gate.release(idle), null)
})

test('one-shot guard takes only the first event', () => {
  const take = oneShot()
  assert.equal(take(), true)
  assert.equal(take(), false)
  assert.equal(take(), false)
})
