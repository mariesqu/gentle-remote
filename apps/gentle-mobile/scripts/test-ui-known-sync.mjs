import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { planKnown } = await import('../src/ui/known-sync.ts')
const { createLastKnown, KEY_PREFIX } = await import('../src/ui/last-known.ts')

const ready = { kind: 'ready', sessions: [] }
const revoked = { kind: 'stopped', reason: { kind: 'revoked', message: 'x' } }
const changed = { kind: 'stopped', reason: { kind: 'trust_list_changed', code: 'X' } }
const confirm = { kind: 'stopped', reason: { kind: 'needs_confirmation', head: { counter: 1, digest: 'd' }, result: {} } }
const connecting = { kind: 'connecting', attempt: 1 }

test('a live Mac is saved; going from live to anything else flushes once', () => {
  let before = new Map()
  let { plan, after } = planKnown(before, [{ conn: 'a', state: ready }])
  assert.deepEqual(plan, { save: ['a'], flush: [], forget: [] })
  ;({ plan, after } = planKnown(after, [{ conn: 'a', state: connecting }]))
  assert.deepEqual(plan, { save: [], flush: ['a'], forget: [] })
  ;({ plan } = planKnown(after, [{ conn: 'a', state: connecting }]))
  assert.deepEqual(plan, { save: [], flush: [], forget: [] })
})

test('a Mac that disappears from the records is forgotten, once', () => {
  const before = new Map([['a', 'live'], ['b', 'other']])
  const { plan, after } = planKnown(before, [{ conn: 'b', state: connecting }])
  assert.deepEqual(plan, { save: [], flush: [], forget: ['a'] })
  assert.deepEqual([...after.keys()], ['b'])
  assert.deepEqual(planKnown(after, [{ conn: 'b', state: connecting }]).plan.forget, [])
})

test('revoked and trust-list-changed Macs are forgotten once and never flushed or saved', () => {
  for (const state of [revoked, changed]) {
    let { plan, after } = planKnown(new Map([['a', 'live']]), [{ conn: 'a', state }])
    assert.deepEqual(plan, { save: [], flush: [], forget: ['a'] })
    ;({ plan, after } = planKnown(after, [{ conn: 'a', state }]))
    assert.deepEqual(plan, { save: [], flush: [], forget: [] })
    // Try again: back to connecting, then live: saved again from scratch.
    ;({ plan, after } = planKnown(after, [{ conn: 'a', state: connecting }]))
    assert.deepEqual(plan, { save: [], flush: [], forget: [] })
    ;({ plan } = planKnown(after, [{ conn: 'a', state: ready }]))
    assert.deepEqual(plan.save, ['a'])
  }
})

test('a Mac waiting for trust-list confirmation keeps its list', () => {
  const { plan } = planKnown(new Map([['a', 'live']]), [{ conn: 'a', state: confirm }])
  assert.deepEqual(plan, { save: [], flush: ['a'], forget: [] })
})

test('forgetting through the store removes what was saved', async () => {
  const data = new Map()
  const known = createLastKnown({
    getItem: async k => data.get(k) ?? null, setItem: async (k, v) => { data.set(k, v) }, removeItem: async k => { data.delete(k) },
  })
  await known.save('a', [{ id: 's', title_or_folder: 't', cwd_display: null, state: 'idle', last_activity_ms: null, pending_approvals: 0 }])
  assert.ok(data.has(KEY_PREFIX + 'a'))
  const { plan } = planKnown(new Map([['a', 'live']]), [])
  for (const conn of plan.forget) await known.forget(conn)
  assert.equal(data.size, 0)
  assert.equal(await known.load('a'), null)
})

test('prune removes the lists of Macs that are no longer paired and nothing else', async () => {
  const data = new Map([[KEY_PREFIX + 'a', '{}'], [KEY_PREFIX + 'b', '{}'], [KEY_PREFIX + 'c', '{}'], ['other-key', 'keep']])
  const known = createLastKnown({
    getItem: async k => data.get(k) ?? null, setItem: async (k, v) => { data.set(k, v) }, removeItem: async k => { data.delete(k) },
    getAllKeys: async () => [...data.keys()],
  })
  await known.prune(['b'])
  assert.deepEqual([...data.keys()].sort(), [KEY_PREFIX + 'b', 'other-key'])
})

test('prune does nothing without getAllKeys, or when the store fails', async () => {
  const data = new Map([[KEY_PREFIX + 'a', '{}']])
  const base = { getItem: async () => null, setItem: async () => {}, removeItem: async k => { data.delete(k) } }
  await createLastKnown(base).prune([])
  assert.equal(data.size, 1)
  await createLastKnown({ ...base, getAllKeys: async () => { throw new Error('disk') } }).prune([])
  assert.equal(data.size, 1)
})
