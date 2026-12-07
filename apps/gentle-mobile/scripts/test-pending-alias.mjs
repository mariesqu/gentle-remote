import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkPendingGeneration, recoverPendingAlias } from '../src/pending-alias.ts'

const alias = 'gentle-ordinary-check-connection-' + 'a'.repeat(32)
for (const [name, initial, deletion, expected, marker, calls] of [
  ['clears a pending key', alias, 'ok', true, null, 'get delete verify remove'],
  ['retains a marker when deletion throws', alias, 'throws', false, alias, 'get delete'],
  ['retains a marker while a key remains', alias, 'noop', false, alias, 'get delete verify'],
  ['drops a malformed marker without deleting a key', 'production-key', 'ok', false, null, 'get remove'],
  ['does nothing without a marker', null, 'ok', true, null, 'get'],
]) {
  test(name, async () => {
    let stored = initial
    let key = 'spki'
    let mode = deletion
    const seen = []
    const deps = {
      async getItem() { seen.push('get'); return stored },
      async removeItem() { seen.push('remove'); stored = null },
      async deleteKey(name) {
        assert.equal(name, alias)
        seen.push('delete')
        if (mode === 'throws') throw new Error('delete failed')
        if (mode === 'ok') key = null
      },
      async publicKey(name) { assert.equal(name, alias); seen.push('verify'); return key },
    }
    assert.equal(await recoverPendingAlias(deps), expected)
    assert.equal(stored, marker)
    assert.deepEqual(seen, calls.split(' '))
    assert.equal(key, expected && initial === alias ? null : 'spki')
    if (mode === 'throws') {
      mode = 'ok'
      seen.length = 0
      assert.equal(await recoverPendingAlias(deps), true)
      assert.deepEqual([stored, key, seen.join(' ')], [null, null, 'get delete verify remove'])
    }
  })
}

for (const errorCode of ['ERR_ALIAS_EXISTS', 'ERR_FAILED', null]) {
  test(errorCode ? `${errorCode} never deletes an unowned alias` : 'successful generation deletes and verifies', async () => {
    let marker = alias
    let key = 'spki'
    const calls = []
    const deps = {
      async removeItem() { calls.push('remove'); marker = null },
      async deleteKey(name) { assert.equal(name, alias); calls.push('delete'); key = null },
      async publicKey(name) { assert.equal(name, alias); calls.push('publicKey'); return key },
    }
    const passed = await checkPendingGeneration(deps, alias, async () => {
      calls.push('generate')
      if (errorCode) throw Object.assign(new Error(errorCode), { code: errorCode })
      return 'spki'
    }, async spki => spki === await deps.publicKey(alias), async () => false)
    assert.equal(passed, errorCode === null)
    assert.equal(marker, null)
    assert.equal(key, errorCode ? 'spki' : null)
    assert.deepEqual(calls, errorCode ? ['generate', 'remove'] :
      ['generate', 'publicKey', 'delete', 'publicKey', 'remove'])
  })
}
