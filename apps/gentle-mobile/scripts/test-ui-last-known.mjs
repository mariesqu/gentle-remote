import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { createLastKnown, KEY_PREFIX } = await import('../src/ui/last-known.ts')

const CONN = 'gr-conn-' + 'a'.repeat(32)
const session = (over = {}) => ({
  id: 's1', title_or_folder: 'api', cwd_display: '~/app', state: 'working', last_activity_ms: 5, pending_approvals: 1,
  // Anything else the host might add must never be kept.
  transcript: 'SECRET', ...over,
})

function rig(start = 1000) {
  const data = new Map()
  const r = { data, clock: start, writes: 0 }
  r.store = {
    getItem: async key => data.get(key) ?? null,
    setItem: async (key, value) => { r.writes++; data.set(key, value) },
    removeItem: async key => { data.delete(key) },
  }
  r.known = createLastKnown(r.store, () => r.clock)
  return r
}

test('save keeps only names, folders, state, time and the approval count', async () => {
  const r = rig()
  await r.known.save(CONN, [session()])
  const raw = r.data.get(KEY_PREFIX + CONN)
  assert.ok(!raw.includes('SECRET') && !raw.includes('transcript'))
  assert.deepEqual(await r.known.load(CONN), {
    asOf: 1000,
    sessions: [{ id: 's1', title: 'api', folder: '~/app', state: 'working', lastActivityMs: 5, pending: 1 }],
  })
})

test('an unchanged list is not written again within a minute; a change is, and so is a later one', async () => {
  const r = rig()
  await r.known.save(CONN, [session()])
  r.clock += 30_000
  await r.known.save(CONN, [session()])
  assert.equal(r.writes, 1)
  await r.known.save(CONN, [session({ state: 'idle' })])
  assert.equal(r.writes, 2)
  r.clock += 61_000
  await r.known.save(CONN, [session({ state: 'idle' })])
  assert.equal(r.writes, 3)
  assert.equal((await r.known.load(CONN)).asOf, 1000 + 30_000 + 61_000)
})

test('flush rewrites the cached list with the time the Mac was last seen; with no cache it does nothing', async () => {
  const r = rig()
  assert.equal(await r.known.flush(CONN), null)
  await r.known.save(CONN, [session()])
  r.clock += 5000
  const written = await r.known.flush(CONN)
  assert.equal(written.asOf, 6000)
  assert.equal((await r.known.load(CONN)).asOf, 6000)
})

test('load survives a restart (a new instance on the same store) and caps what it reads', async () => {
  const r = rig()
  await r.known.save(CONN, Array.from({ length: 70 }, (_, i) => session({ id: 's' + i })))
  const again = createLastKnown(r.store, () => 0)
  assert.equal((await again.load(CONN)).sessions.length, 64)
})

test('a damaged, foreign or unknown-state value loads as nothing', async () => {
  const r = rig()
  for (const bad of ['not json', '[]', '{"asOf":"x","sessions":[]}', '{"asOf":1,"sessions":[{"id":1}]}',
    '{"asOf":1,"sessions":[{"id":"a","title":"t","folder":null,"state":"exploding","lastActivityMs":null,"pending":0}]}']) {
    r.data.set(KEY_PREFIX + CONN, bad)
    assert.equal(await r.known.load(CONN), null, bad)
  }
  assert.equal(await r.known.load('gr-conn-none'), null)
})

test('forget removes the stored list and the cache', async () => {
  const r = rig()
  await r.known.save(CONN, [session()])
  await r.known.forget(CONN)
  assert.equal(await r.known.load(CONN), null)
  assert.equal(await r.known.flush(CONN), null)
  assert.equal(r.data.size, 0)
})

test('a failing store never rejects save or flush', async () => {
  const r = rig()
  r.store.setItem = async () => { throw new Error('disk') }
  await r.known.save(CONN, [session()])
  assert.ok(await r.known.flush(CONN) !== undefined)
})
