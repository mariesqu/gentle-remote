import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { relativeTime, rowsFrom, rowsFromKnown, macStatus, showsLastKnown } = await import('../src/ui/session-rows.ts')

const NOW = 1_800_000_000_000
const session = (over = {}) => ({
  id: 'abcdef0123456789', title_or_folder: 'api-service', cwd_display: '~/projects/app',
  state: 'working', last_activity_ms: NOW - 5 * 60_000, pending_approvals: 0, ...over,
})

test('relative times', () => {
  assert.equal(relativeTime(null, NOW), null)
  assert.equal(relativeTime(NOW - 10_000, NOW), 'just now')
  assert.equal(relativeTime(NOW + 5000, NOW), 'just now')
  assert.equal(relativeTime(NOW - 5 * 60_000, NOW), '5 min ago')
  assert.equal(relativeTime(NOW - 59 * 60_000, NOW), '59 min ago')
  assert.equal(relativeTime(NOW - 3 * 3_600_000, NOW), '3 h ago')
  assert.equal(relativeTime(NOW - 49 * 3_600_000, NOW), '2 d ago')
})

test('a row has a title, the folder, a state word and a tone, in the host order', () => {
  const rows = rowsFrom([
    session({ id: 'a', state: 'waiting_approval', pending_approvals: 1 }),
    session({ id: 'b', state: 'idle', title_or_folder: null, cwd_display: null, last_activity_ms: null }),
    session({ id: 'c', state: 'unknown' }),
  ], NOW)
  assert.deepEqual(rows.map(r => r.id), ['a', 'b', 'c'])
  assert.deepEqual(
    [rows[0].stateLabel, rows[0].tone, rows[0].pending, rows[0].activity, rows[0].folder],
    ['Needs you', 'warn', 1, '5 min ago', '~/projects/app'])
  assert.deepEqual([rows[1].title, rows[1].folder, rows[1].activity, rows[1].stateLabel, rows[1].tone], ['b', null, null, 'Idle', 'idle'])
  assert.equal(rows[2].stateLabel, 'Unknown')
  assert.equal(rowsFrom([session()], NOW)[0].stateLabel, 'Working')
  assert.equal(rowsFrom([session()], NOW)[0].tone, 'info')
})

test('an untitled session falls back to the first 8 characters of its id', () => {
  assert.equal(rowsFrom([session({ title_or_folder: null })], NOW)[0].title, 'abcdef01')
})

test('last-known rows carry no last-activity text and the saved state', () => {
  const rows = rowsFromKnown({ asOf: NOW, sessions: [{ id: 'k', title: 'old', folder: '~/x', state: 'idle', lastActivityMs: NOW - 1, pending: 0 }] })
  assert.deepEqual(rows, [{ id: 'k', title: 'old', folder: '~/x', state: 'idle', stateLabel: 'Idle', tone: 'idle', pending: 0, activity: null }])
})

test('macStatus words and tones for every controller state', () => {
  assert.deepEqual(macStatus({ kind: 'ready', sessions: [] }), { text: 'Live', tone: 'ok', live: true, detail: null })
  assert.equal(macStatus({ kind: 'ready', sessions: [], unavailable: true }).detail, "This Mac can't read its session folder.")
  assert.deepEqual(macStatus({ kind: 'connecting', attempt: 1 }), { text: 'Connecting', tone: 'info', live: false, detail: null })
  assert.deepEqual(macStatus({ kind: 'backoff', attempt: 2, delayMs: 2300, nextAt: 0 }), { text: 'Reconnecting in 3 s', tone: 'warn', live: false, detail: null })
  assert.deepEqual(macStatus({ kind: 'idle' }), { text: 'Not connected', tone: 'idle', live: false, detail: null })
  const stopped = reason => macStatus({ kind: 'stopped', reason })
  assert.deepEqual(stopped({ kind: 'revoked', message: 'gone' }), { text: 'Revoked', tone: 'err', live: false, detail: 'gone' })
  assert.deepEqual(stopped({ kind: 'needs_confirmation', head: { counter: 1, digest: 'd' }, result: {} }),
    { text: 'Trust list not confirmed', tone: 'warn', live: false, detail: 'Confirm the trust list to connect.' })
  assert.deepEqual(stopped({ kind: 'trust_list_changed', code: 'X' }), {
    text: 'Trust list changed', tone: 'err', live: false,
    detail: "Your Mac's trust list changed unexpectedly. Stop using this connection and check your Mac.",
  })
  assert.deepEqual(stopped({ kind: 'repair_needed', message: 'pair again' }), { text: 'Pair again', tone: 'err', live: false, detail: 'pair again' })
})

test('the last-known list is shown only while connecting or backing off', () => {
  assert.equal(showsLastKnown({ kind: 'connecting', attempt: 1 }), true)
  assert.equal(showsLastKnown({ kind: 'backoff', attempt: 1, delayMs: 1, nextAt: 0 }), true)
  for (const state of [{ kind: 'ready', sessions: [] }, { kind: 'idle' }, { kind: 'stopped', reason: { kind: 'revoked', message: '' } }]) {
    assert.equal(showsLastKnown(state), false)
  }
})
