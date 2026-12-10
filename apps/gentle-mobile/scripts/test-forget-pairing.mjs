import assert from 'node:assert/strict'
import { beforeEach, test } from 'node:test'
import { journal, keys, secrets, storage } from './mobile-test-hooks.mjs'

const { forgetPairing } = await import('../src/forget-pairing.ts')
const { createReconnectManager } = await import('../src/reconnect-manager.ts')
const { loadRecords } = await import('../src/pairing-registration.ts')
const { KEY_PREFIX } = await import('../src/ui/last-known.ts')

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
