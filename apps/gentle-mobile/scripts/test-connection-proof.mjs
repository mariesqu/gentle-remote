import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { deviceProofMessage, normalizeLowS, verifyConnectionProof } from '../src/connection-proof.ts'

const vector = JSON.parse(readFileSync(new URL('../../../docs/vectors/device-proof-p256.json', import.meta.url)))
const hash = sha256(hexToBytes(vector.transcript))

test('builds the exact device proof message from the transcript hash', () => {
  assert.equal(bytesToHex(hash), vector.hash)
  assert.equal(bytesToHex(deviceProofMessage(hash)), vector.message)
})

test('verifies the host vector', () => {
  assert.equal(verifyConnectionProof(vector.spki, hash, vector.signature), true)
  assert.equal(normalizeLowS(vector.signature), vector.signature)
})

test('normalizes the high-S counterpart to the canonical low-S signature', () => {
  const low = normalizeLowS(vector.reject.high_s.signature)
  assert.equal(low, vector.signature)
  assert.equal(verifyConnectionProof(vector.spki, hash, low), true)
})

for (const [name, rejected] of Object.entries(vector.reject)) {
  test(`rejects ${name}`, () => {
    assert.equal(verifyConnectionProof(
      rejected.spki ?? vector.spki,
      rejected.hash ? hexToBytes(rejected.hash) : hash,
      rejected.signature ?? vector.signature,
    ), false)
    if (['malformed_der', 'noncanonical_der', 'raw_signature', 'truncated_signature', 'trailing_signature'].includes(name)) {
      assert.throws(() => normalizeLowS(rejected.signature))
    }
  })
}

test('rejects short and long transcript hashes', () => {
  for (const length of [31, 33]) {
    const wrong = new Uint8Array(length)
    assert.throws(() => deviceProofMessage(wrong), RangeError)
    assert.equal(verifyConnectionProof(vector.spki, wrong, vector.signature), false)
  }
})
