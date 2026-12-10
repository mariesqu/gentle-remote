import assert from 'node:assert/strict'
import { beforeEach, test } from 'node:test'
import { journal, keys, secrets, storage } from './mobile-test-hooks.mjs'
import { chainOf, fakeHost, headAt } from './registry-chain.mjs'

const { forgetPairing } = await import('../src/forget-pairing.ts')
const { createReconnectManager } = await import('../src/reconnect-manager.ts')
const { loadRecords } = await import('../src/pairing-registration.ts')
const { KEY_PREFIX } = await import('../src/ui/last-known.ts')
const { pairWithHost } = await import('../src/pairing-registration.ts')
const { createReconnectController } = await import('../src/reconnect-controller.ts')
const { reconnectSession } = await import('../src/reconnect-session.ts')
const { loadPin } = await import('../src/pin-store.ts')

const A = { conn: 'gr-conn-' + 'a'.repeat(32), approve: 'gr-approve-' + 'a'.repeat(32), state: 'activated', host: { cellUrl: 'https://cell.example', directorUrl: 'https://director.example', relayHostId: 'aaaaaa0123456789', hostKeyB64: 'A'.repeat(43) + '=' } }
const B = { conn: 'gr-conn-' + 'b'.repeat(32), approve: 'gr-approve-' + 'b'.repeat(32), state: 'unconfirmed' }
const MARKER = 'gentle-pairing-paired'

let deleted
beforeEach(() => {
  journal.clear(); secrets.clear(); deleted = []
  keys.delete = async alias => { deleted.push(alias) }
})

function seed(records) {
  journal.set(MARKER, JSON.stringify({ v: 1, records }))
  for (const r of records) {
    if (!r.conn) continue
    secrets.set(`gentle-pin-${r.conn}`, 'pin')
    secrets.set(`gentle-resume-${r.conn}`, 'token')
    journal.set(KEY_PREFIX + r.conn, '{"asOf":1,"sessions":[]}')
  }
}

function manager() {
  const made = []
  const m = createReconnectManager({
    loadRecords,
    createController: record => {
      const c = { record, state: { kind: 'idle' }, started: 0, stopped: 0, start() { c.started++ }, stop() { c.stopped++ }, appState() {} }
      made.push(c)
      return c
    },
    service: { update: async () => {}, dispose: async () => {} },
  })
  return { m, made }
}

test('forgets exactly that Mac and leaves every other one alone', async () => {
  seed([A, B])
  const { m, made } = manager()
  await m.refresh()
  await forgetPairing(A.conn, m, storage)
  assert.deepEqual((await loadRecords()).map(r => r.conn), [B.conn])
  assert.deepEqual([...secrets.keys()].sort(), [`gentle-pin-${B.conn}`, `gentle-resume-${B.conn}`])
  assert.deepEqual([...journal.keys()].sort(), [KEY_PREFIX + B.conn, MARKER].sort())
  assert.deepEqual(deleted.sort(), [A.approve, A.conn].sort(), "only this Mac's own connection and approval keys")
  assert.equal(made[0].stopped, 1, 'its reconnect attempt is stopped')
  assert.equal(made[1].stopped, 0)
  assert.deepEqual(m.rows().map(row => row.conn), [B.conn])
})

test('a stopped controller is not recreated by a later refresh', async () => {
  seed([A])
  const { m, made } = manager()
  await m.refresh()
  await forgetPairing(A.conn, m, storage)
  await m.refresh()
  assert.equal(made.length, 1)
  assert.deepEqual(m.rows(), [])
})

test('is idempotent and safe on partial state', async () => {
  seed([{ conn: A.conn, state: 'activated' }])
  secrets.delete(`gentle-pin-${A.conn}`)
  journal.delete(KEY_PREFIX + A.conn)
  const { m } = manager()
  await m.refresh()
  await forgetPairing(A.conn, m, storage)
  await forgetPairing(A.conn, m, storage)
  await forgetPairing('gr-conn-' + 'c'.repeat(32), m, storage)
  assert.deepEqual(await loadRecords(), [])
  assert.equal(secrets.size, 0)
})

test('a key that cannot be deleted keeps the record so Forget can be tried again', async () => {
  seed([A])
  const { m } = manager()
  await m.refresh()
  keys.delete = async () => { throw new Error('keystore busy') }
  await assert.rejects(forgetPairing(A.conn, m, storage), /keystore busy/)
  assert.deepEqual((await loadRecords()).map(r => r.conn), [A.conn])
  keys.delete = async alias => { deleted.push(alias) }
  await forgetPairing(A.conn, m, storage)
  assert.deepEqual(await loadRecords(), [])
  assert.equal(secrets.size, 0)
})

test('manager.forget stops the controller, drops the row and tells subscribers', async () => {
  seed([A, B])
  const { m, made } = manager()
  await m.refresh()
  let told = 0
  m.subscribe(() => { told++ })
  await m.forget(A.conn)
  assert.equal(made[0].stopped, 1)
  assert.deepEqual(m.rows().map(row => row.conn), [B.conn])
  assert.ok(told >= 1)
  await m.forget(A.conn)
  assert.equal(made[0].stopped, 1, 'forgetting an unknown Mac does nothing')
})

test('a dial in flight cannot write the pin again after Forget', async () => {
  const chain = chainOf(3)
  const record = { conn: A.conn, approve: A.approve, state: 'activated', head: headAt(chain, 3) }
  seed([record])
  const host = fakeHost(chain)
  let release
  const gate = new Promise(resolve => { release = resolve })
  let dialing
  const reached = new Promise(resolve => { dialing = resolve })
  const connect = async () => {
    dialing()
    await gate // an uncooperative dial: it ignores the abort signal until the gate opens
    return { close() {}, hostInfoPage: async params => host.call(params) }
  }
  const m = createReconnectManager({
    loadRecords,
    createController: (rec, hooks) => createReconnectController({
      record: rec, onState: hooks.onState, onEvent: hooks.onEvent,
      reconnect: (r, options) => reconnectSession(r, { ...options, connect }),
      clearRevoked: async () => false, confirmPin: async () => { throw new Error('unused') },
    }),
    service: { update: async () => {}, dispose: async () => {} },
  })
  await m.refresh()
  await reached
  let forgotten = false
  const forgetting = forgetPairing(A.conn, m, storage).then(() => { forgotten = true })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(forgotten, false, 'Forget waits for the dial in flight')
  release()
  await forgetting
  assert.equal(await loadPin(A.conn), null, 'the dial did not recreate the pin')
  assert.equal(secrets.has(`gentle-pin-${A.conn}`), false)
  assert.deepEqual(await loadRecords(), [])
  assert.deepEqual(m.rows(), [])
})

const SLOT_CONN = 'gentle-pairing-pending-conn'
const SLOT_APPROVE = 'gentle-pairing-pending-approve'
// What `keep` leaves when the record was written but clearing the slots failed (`slotsFail`).
const seedSlots = (record, other = {}) => {
  journal.set(SLOT_CONN, JSON.stringify({ alias: record.conn, phase: 'post-pending' }))
  journal.set(SLOT_APPROVE, JSON.stringify({ alias: record.approve, phase: 'post-pending' }))
  Object.entries(other).forEach(([key, value]) => journal.set(key, value))
}

test('pending slots that still name the Mac are cleared, so a later pairing does not adopt it again', async () => {
  seed([A, B])
  seedSlots(A)
  const { m } = manager()
  await m.refresh()
  await forgetPairing(A.conn, m, storage)
  assert.equal(journal.has(SLOT_CONN), false)
  assert.equal(journal.has(SLOT_APPROVE), false)
  // pairWithHost adopts post-pending slots first, then fails at the (invalid) pairing code.
  await pairWithHost('not a pairing code', 'test').catch(() => {})
  assert.deepEqual((await loadRecords()).map(r => r.conn), [B.conn], 'no record was recreated for the forgotten Mac')
})

test('a slot that names another pairing is left alone', async () => {
  seed([A, B])
  seedSlots(B)
  const { m } = manager()
  await m.refresh()
  await forgetPairing(A.conn, m, storage)
  assert.ok(journal.has(SLOT_CONN) && journal.has(SLOT_APPROVE))
})

test('a slot that cannot be cleared keeps the record and rejects', async () => {
  seed([A])
  seedSlots(A)
  const { m } = manager()
  await m.refresh()
  const original = storage.removeItem
  storage.removeItem = async key => { if (key === SLOT_CONN) throw new Error('slot busy'); return original(key) }
  try { await assert.rejects(forgetPairing(A.conn, m, storage), /slot busy/) } finally { storage.removeItem = original }
  assert.deepEqual((await loadRecords()).map(r => r.conn), [A.conn])
  await forgetPairing(A.conn, m, storage)
  assert.deepEqual(await loadRecords(), [])
  assert.equal(journal.has(SLOT_CONN), false)
})

test('a last-known list that cannot be deleted keeps the record so Forget can be tried again', async () => {
  seed([A])
  const { m } = manager()
  await m.refresh()
  const failing = { ...storage, removeItem: async () => { throw new Error('storage busy') } }
  await assert.rejects(forgetPairing(A.conn, m, failing), /storage busy/)
  assert.deepEqual((await loadRecords()).map(r => r.conn), [A.conn])
  assert.ok(journal.has(KEY_PREFIX + A.conn))
  await forgetPairing(A.conn, m, storage)
  assert.deepEqual(await loadRecords(), [])
  assert.equal(journal.has(KEY_PREFIX + A.conn), false)
})
