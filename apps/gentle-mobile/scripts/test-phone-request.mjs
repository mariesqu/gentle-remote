import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import {
  approvalDigest, decisionFits, parseDecision, promptMessage, respondMessage, verifyPhoneSignature,
} from '../src/phone-request.ts'

const v = JSON.parse(readFileSync(new URL('../../../docs/vectors/phone-requests.json', import.meta.url)))
const fingerprint = hexToBytes(v.host_fingerprint)
const nonce = hexToBytes(v.host_nonce)

// The vectors name the content fields as the wire does; the module takes camelCase.
const content = c => ({
  requestId: c.request_id, kind: c.type, tool: c.tool, title: c.title, message: c.message, options: c.options,
})

function build(vector) {
  const i = vector.input
  if (vector.method === 'session.prompt') {
    return promptMessage({
      hostFingerprint: fingerprint, sessionId: i.session_id, epoch: i.epoch, revision: i.revision,
      text: i.text, expires: i.expires, idem: i.idem,
    })
  }
  return respondMessage({
    hostFingerprint: fingerprint, sessionId: i.session_id, epoch: i.epoch, revision: i.revision,
    requestId: i.request_id, hostNonce: nonce, digest: hexToBytes(vector.digest), decision: parseDecision(i.decision),
    expires: i.expires, idem: i.idem,
  })
}

for (const vector of v.valid) {
  test(`valid: ${vector.name}`, () => {
    assert.equal(bytesToHex(build(vector)), vector.message)
    if (vector.content) {
      assert.equal(bytesToHex(approvalDigest(content(vector.content))), vector.digest)
      assert.doesNotThrow(() => decisionFits(parseDecision(vector.input.decision), content(vector.content)))
    }
    assert.equal(verifyPhoneSignature(v.key.spki, hexToBytes(vector.message), vector.signature), null)
    // Parity with the vetted library: standard low-S DER verification of SHA-256(message).
    const point = hexToBytes(v.key.spki.slice(52))
    assert.equal(p256.verify(vector.signature, sha256(hexToBytes(vector.message)), point, { format: 'der', lowS: true }), true)
  })
}

for (const vector of v.negative_decisions) {
  test(`negative decision: ${vector.name}`, () => {
    // Some are not canonical wire forms at all; the rest parse but do not fit the request.
    assert.throws(() => decisionFits(parseDecision(vector.decision), content(vector.content)), { message: vector.error })
  })
}

test('an answer built directly must name a displayed option: a non-negative integer index', () => {
  const ask = { requestId: 'r', kind: 'ask_user', tool: null, title: 't', message: 'm', options: ['a', 'b'] }
  assert.doesNotThrow(() => decisionFits({ kind: 'answer', index: 1 }, ask))
  for (const index of [-1, 0.5, Number.NaN, 2]) {
    assert.throws(() => decisionFits({ kind: 'answer', index }, ask), { message: 'BadDecision' })
  }
})

for (const vector of v.negative_digests) {
  test(`negative digest: ${vector.name}`, () => {
    assert.notEqual(bytesToHex(approvalDigest(content(vector.content))), vector.digest)
  })
}

for (const vector of v.negative_signatures) {
  test(`negative signature: ${vector.name}`, () => {
    assert.equal(verifyPhoneSignature(vector.spki, hexToBytes(vector.message), vector.signature), vector.error)
  })
}

test('refuses a malformed request when building the digest', () => {
  const base = { requestId: 'r', title: 't', message: 'm' }
  assert.throws(() => approvalDigest({ ...base, kind: 'tool', tool: null, options: [] }), { message: 'BadToolRequest' })
  assert.throws(() => approvalDigest({ ...base, kind: 'tool', tool: '', options: [] }), { message: 'BadToolRequest' })
  assert.throws(() => approvalDigest({ ...base, kind: 'tool', tool: 'bash', options: ['x'] }), { message: 'BadToolRequest' })
  assert.throws(() => approvalDigest({ ...base, kind: 'ask_user', tool: 'bash', options: ['x'] }), { message: 'BadAskUser' })
  assert.throws(() => approvalDigest({ ...base, kind: 'ask_user', tool: null, options: [] }), { message: 'BadAskUser' })
})

test('rejects a field of the wrong size', () => {
  assert.throws(() => promptMessage({
    hostFingerprint: new Uint8Array(31), sessionId: 's', epoch: 'e', revision: 1, text: 't', expires: 1, idem: 'i',
  }))
})

test('parses the canonical decisions', () => {
  assert.deepEqual(parseDecision('allow_once'), { kind: 'allow_once' })
  assert.deepEqual(parseDecision('deny'), { kind: 'deny' })
  assert.deepEqual(parseDecision('answer:0'), { kind: 'answer', index: 0 })
  assert.deepEqual(parseDecision('answer:4294967295'), { kind: 'answer', index: 4294967295 })
})
