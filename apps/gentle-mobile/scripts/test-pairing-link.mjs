import assert from 'node:assert/strict'
import { test } from 'node:test'
import { oneShot, pairingLinkFrom } from '../src/pairing-link.ts'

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

test('one-shot guard takes only the first event', () => {
  const take = oneShot()
  assert.equal(take(), true)
  assert.equal(take(), false)
  assert.equal(take(), false)
})
