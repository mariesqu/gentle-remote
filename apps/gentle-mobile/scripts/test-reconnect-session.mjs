import assert from 'node:assert/strict'
import { beforeEach, test } from 'node:test'
import { bytesToHex } from '@noble/hashes/utils'
import { journal, keys, secrets } from './mobile-test-hooks.mjs'
import { chainOf, fakeHost, headAt, pinAt } from './registry-chain.mjs'
import { encodePin } from '../src/registry-pin.ts'

const { reconnectSession } = await import('../src/reconnect-session.ts')
const { ReconnectError } = await import('../src/reconnect.ts')
const { PinStoreError, loadPin, removePin, savePin } = await import('../src/pin-store.ts')
const { loadRecords, recoverPairingAliases, updateRecord } = await import('../src/pairing-registration.ts')

const ALIAS = 'gr-conn-' + '1'.repeat(32)
const OTHER = 'gr-conn-' + '3'.repeat(32)
const PIN_KEY = `gentle-pin-${ALIAS}`
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
const encoded = pin => bytesToHex(encodePin(pin))
const storedPin = async () => { const pin = await loadPin(ALIAS); return pin && encoded(pin) }
const recordOf = (chain, counter) => ({ conn: ALIAS, state: 'activated', head: headAt(chain, counter) })

beforeEach(() => { secrets.clear(); journal.clear() })

/** A `connect` whose connection answers `host.info` through `handler(params)`; counts dials and closes. */
function dialer(handler) {
  const log = { dials: 0, closes: 0 }
  const connect = async () => {
    log.dials++
    return {
      close() { log.closes++ },
      hostInfoPage: async params => {
        const reply = await handler(params)
        // The real connection turns the host's `{error}` into a host_error carrying the code.
        if (reply.error !== undefined) throw new ReconnectError('host_error', 'Host refused the request', reply.error)
        return reply
      },
    }
  }
  return { connect, log }
}

// ---- first pin ----------------------------------------------------------------------------------

test('first pin: pairing\'s head, still the head, pins that record and hands out the connection', async () => {
  const chain = chainOf(3)
  const host = fakeHost(chain)
  const { connect, log } = dialer(host.call)
  const result = await reconnectSession(recordOf(chain, 3), { connect })
  assert.equal(result.kind, 'ready')
  assert.equal(result.pinned, 'first')
  assert.deepEqual(result.head, headAt(chain, 3))
  assert.equal(typeof result.conn.hostInfoPage, 'function')
  assert.deepEqual(host.calls[0], { since_counter: 3, include_pinned: true })
  assert.equal(await storedPin(), encoded(pinAt(chain, 3)))
  assert.deepEqual(log, { dials: 1, closes: 0 })
})

test('first pin: a head that moved since pairing is extended silently and the new head is pinned', async () => {
  const chain = chainOf(5)
  const host = fakeHost(chain)
  const { connect } = dialer(host.call)
  const result = await reconnectSession(recordOf(chain, 2), { connect })
  assert.equal(result.kind, 'ready')
  assert.equal(result.pinned, 'first')
  assert.deepEqual(result.head, headAt(chain, 5))
  assert.deepEqual(host.calls[0], { since_counter: 2, include_pinned: true })
  assert.equal(await storedPin(), encoded(pinAt(chain, 5)))
})

test('first pin: a record whose digest is not the one pairing reported is refused and nothing is pinned', async () => {
  const chain = chainOf(3)
  const wrong = { ...recordOf(chain, 3), head: headAt(chainOf(3, 1), 3) }
  const { connect, log } = dialer(fakeHost(chain).call)
  assert.deepEqual(await reconnectSession(wrong, { connect }), { kind: 'trust_list_changed', code: 'ConfirmedDigestMismatch' })
  assert.equal(await storedPin(), null)
  assert.equal(log.closes, 1)
})

test('first pin: a counter the host does not hold is refused as UnknownSince', async () => {
  const chain = chainOf(3)
  const { connect, log } = dialer(fakeHost(chain).call)
  const result = await reconnectSession({ ...recordOf(chain, 3), head: { counter: 9, digest: headAt(chain, 3).digest } }, { connect })
  assert.deepEqual(result, { kind: 'trust_list_changed', code: 'UnknownSince' })
  assert.equal(await storedPin(), null)
  assert.equal(log.closes, 1)
})

test('first pin: a host that sends no pinned record is refused', async () => {
  const chain = chainOf(3)
  const host = fakeHost(chain)
  const { connect } = dialer(async params => ({ ...(await host.call(params)), pinned_record: null }))
  assert.deepEqual(await reconnectSession(recordOf(chain, 3), { connect }), { kind: 'trust_list_changed', code: 'PinnedRecordMissing' })
  assert.equal(await storedPin(), null)
})

test('a record with no pin and no head cannot be pinned yet: nothing is asked of the host', async () => {
  const host = fakeHost(chainOf(3))
  const { connect, log } = dialer(host.call)
  const result = await reconnectSession({ conn: ALIAS, state: 'unconfirmed' }, { connect })
  assert.deepEqual(result, { kind: 'trust_list_changed', code: 'NoConfirmedHead' })
  assert.deepEqual(host.calls, [])
  assert.equal(log.closes, 1)
})

// ---- a stored pin -------------------------------------------------------------------------------

test('an extending head advances the pin; the same head keeps it', async () => {
  const chain = chainOf(4)
  await savePin(ALIAS, pinAt(chain, 2))
  const { connect } = dialer(fakeHost(chain).call)
  const advanced = await reconnectSession(recordOf(chain, 2), { connect })
  assert.equal(advanced.kind, 'ready')
  assert.equal(advanced.pinned, 'advanced')
  assert.deepEqual(advanced.head, headAt(chain, 4))
  assert.equal(await storedPin(), encoded(pinAt(chain, 4)))
  const kept = await reconnectSession(recordOf(chain, 2), { connect })
  assert.equal(kept.kind, 'ready')
  assert.equal(kept.pinned, 'kept')
  assert.equal(await storedPin(), encoded(pinAt(chain, 4)))
})

test('trust list changed: a chain that does not contain the pinned record is refused, the old pin kept, the connection closed', async () => {
  const mine = chainOf(2)
  await savePin(ALIAS, pinAt(mine, 2))
  const { connect, log } = dialer(fakeHost(chainOf(4, 1)).call)
  assert.deepEqual(await reconnectSession(recordOf(mine, 2), { connect }), { kind: 'trust_list_changed', code: 'PinnedRecordMismatch' })
  assert.equal(await storedPin(), encoded(pinAt(mine, 2)))
  assert.equal(log.closes, 1)
})

test('trust list changed: a host holding fewer records than the pin is refused and the pin kept', async () => {
  const chain = chainOf(3)
  await savePin(ALIAS, pinAt(chain, 3))
  const { connect } = dialer(fakeHost(chain.slice(0, 1)).call)
  assert.deepEqual(await reconnectSession(recordOf(chain, 3), { connect }), { kind: 'trust_list_changed', code: 'UnknownSince' })
  assert.equal(await storedPin(), encoded(pinAt(chain, 3)))
})

test('trust list changed: a malformed host answer is refused, never retried', async () => {
  const chain = chainOf(3)
  await savePin(ALIAS, pinAt(chain, 3))
  const { connect } = dialer(async () => ({ head: { counter: 3, digest: 'ab'.repeat(32) }, records: ['not base64!'] }))
  assert.deepEqual(await reconnectSession(recordOf(chain, 3), { connect }), { kind: 'trust_list_changed', code: 'MalformedReply' })
  assert.equal(await storedPin(), encoded(pinAt(chain, 3)))
})

test('a head that changes between pages is a retry and leaves the pin alone', async () => {
  const chain = chainOf(300)
  await savePin(ALIAS, pinAt(chain, 1))
  const host = fakeHost(chain, { size: 256 })
  let calls = 0
  const { connect, log } = dialer(async params => {
    const reply = await host.call(params)
    return calls++ === 0 ? reply : { ...reply, head: { ...reply.head, counter: 299 } }
  })
  assert.deepEqual(await reconnectSession(recordOf(chain, 1), { connect }), { kind: 'retry', why: 'head_changed' })
  assert.equal(await storedPin(), encoded(pinAt(chain, 1)))
  assert.equal(log.closes, 1)
})

test('a transport error during the check is a retry with that error; the pin stays', async () => {
  const chain = chainOf(3)
  await savePin(ALIAS, pinAt(chain, 2))
  const { connect, log } = dialer(async () => { throw new ReconnectError('timeout', 'Reconnect reply timed out') })
  const result = await reconnectSession(recordOf(chain, 2), { connect })
  assert.equal(result.kind, 'retry')
  assert.equal(result.why, 'transient')
  assert.equal(result.error.code, 'timeout')
  assert.equal(await storedPin(), encoded(pinAt(chain, 2)))
  assert.equal(log.closes, 1)
})

test('a failed pin write is a retry that pins nothing; the next reconnect pins', async () => {
  const chain = chainOf(3)
  const { connect, log } = dialer(fakeHost(chain).call)
  const set = secrets.set
  secrets.set = () => { throw new Error('store unavailable') }
  try {
    const result = await reconnectSession(recordOf(chain, 3), { connect })
    assert.deepEqual([result.kind, result.why], ['retry', 'transient'])
  } finally { secrets.set = set }
  assert.equal(await storedPin(), null)
  assert.equal(log.closes, 1)
  assert.equal((await reconnectSession(recordOf(chain, 3), { connect })).pinned, 'first')
  assert.equal(await storedPin(), encoded(pinAt(chain, 3)))
})

test('an unreadable stored pin is refused as PinCorrupt, left as it is, and the host is never asked', async () => {
  secrets.set(PIN_KEY, 'AAAA')
  const host = fakeHost(chainOf(3))
  const { connect, log } = dialer(host.call)
  assert.deepEqual(await reconnectSession(recordOf(chainOf(3), 3), { connect }), { kind: 'trust_list_changed', code: 'PinCorrupt' })
  assert.equal(secrets.get(PIN_KEY), 'AAAA')
  assert.deepEqual(host.calls, [])
  assert.equal(log.closes, 1)
})

// ---- connect errors and ordering ---------------------------------------------------------------

test('a connect failure is thrown as it is, and a record with no connection alias must re-pair', async () => {
  const refused = async () => { throw new ReconnectError('relay_refused', 'Relay did not accept the reconnect credential') }
  await assert.rejects(reconnectSession(recordOf(chainOf(1), 1), { connect: refused }), error => error.code === 'relay_refused')
  await assert.rejects(reconnectSession({ state: 'activated' }, { connect: refused }), error => error.code === 'repair_needed')
})

test('reconnects of one connection run one at a time, so the second sees the first one\'s pin', async () => {
  const chain = chainOf(3)
  const host = fakeHost(chain)
  let inflight = 0, most = 0
  const { connect } = dialer(async params => {
    most = Math.max(most, ++inflight)
    await pause(5)
    inflight--
    return host.call(params)
  })
  const results = await Promise.all([reconnectSession(recordOf(chain, 3), { connect }), reconnectSession(recordOf(chain, 3), { connect })])
  assert.deepEqual(results.map(r => r.pinned), ['first', 'kept'])
  assert.equal(most, 1)
})

// ---- pin store ---------------------------------------------------------------------------------

test('savePin is monotonic: lower or same-counter different pins are refused, an identical pin writes nothing', async () => {
  const chain = chainOf(4)
  await savePin(ALIAS, pinAt(chain, 2))
  assert.equal(Buffer.from(secrets.get(PIN_KEY), 'base64').length, 106)
  const before = secrets.get(PIN_KEY)
  const refusal = pin => assert.rejects(savePin(ALIAS, pin), error => error instanceof PinStoreError && error.code === 'PinRegression')
  await refusal(pinAt(chain, 1))
  await refusal(pinAt(chainOf(2, 1), 2))
  assert.equal(secrets.get(PIN_KEY), before)
  const set = secrets.set
  secrets.set = () => assert.fail('an identical pin must not be written again')
  try { await savePin(ALIAS, pinAt(chain, 2)) } finally { secrets.set = set }
  await savePin(ALIAS, pinAt(chain, 4))
  assert.equal(await storedPin(), encoded(pinAt(chain, 4)))
})

test('pins are per connection alias, and removePin forgets one without error when none is stored', async () => {
  const chain = chainOf(2)
  await savePin(ALIAS, pinAt(chain, 2))
  assert.equal(await loadPin(OTHER), null)
  await removePin(ALIAS)
  await removePin(ALIAS)
  assert.equal(await loadPin(ALIAS), null)
})

test('deleting a pairing key also deletes its pin and reconnect credential', async () => {
  Object.assign(keys, { publicKey: async () => null, delete: async () => {} })
  await savePin(ALIAS, pinAt(chainOf(2), 2))
  secrets.set(`gentle-resume-${ALIAS}`, 'R'.repeat(43))
  journal.set('gentle-pairing-pending-conn', ALIAS)
  assert.equal(await recoverPairingAliases(), true)
  assert.deepEqual([...secrets.keys()], [])
})

// ---- record updates ----------------------------------------------------------------------------

test('updateRecord changes one record, keeps the others, and concurrent updates all survive', async () => {
  const digest = 'ab'.repeat(32)
  journal.set('gentle-pairing-paired', JSON.stringify({ v: 1, records: [
    { conn: ALIAS, approve: 'gr-approve-' + '2'.repeat(32), state: 'unconfirmed' },
    { conn: OTHER, approve: 'gr-approve-' + '4'.repeat(32), state: 'activated', head: { counter: 1, digest } },
  ] }))
  await Promise.all([
    updateRecord(ALIAS, { state: 'activated' }),
    updateRecord(OTHER, { head: { counter: 2, digest } }),
  ])
  assert.deepEqual(await loadRecords(), [
    { conn: ALIAS, approve: 'gr-approve-' + '2'.repeat(32), state: 'activated' },
    { conn: OTHER, approve: 'gr-approve-' + '4'.repeat(32), state: 'activated', head: { counter: 2, digest } },
  ])
  const before = journal.get('gentle-pairing-paired')
  await assert.rejects(updateRecord('gr-conn-' + '9'.repeat(32), { state: 'activated' }), /No paired record/)
  assert.equal(journal.get('gentle-pairing-paired'), before)
})
