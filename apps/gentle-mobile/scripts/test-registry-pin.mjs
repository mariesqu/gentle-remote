import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils'
import {
  HARD_PAGE_CAP, PIN_LEN, Refusal, checkFirstPage, checkNextPage, decodePin, decodeRecord, encodePin,
  pinFromPairing, verifyExtension,
} from '../src/registry-pin.ts'

const vectors = JSON.parse(readFileSync(new URL('../../../docs/vectors/registry-pin.json', import.meta.url)))
const hex = (text) => hexToBytes(text)

function refusalOf(fn) {
  try {
    fn()
  } catch (error) {
    assert.ok(error instanceof Refusal, `expected a Refusal, got ${error}`)
    return error
  }
  assert.fail('expected a refusal')
}

// ---- shared vectors (crates/phone-pin/tests/vectors.rs) -------------------------------------

assert.equal(vectors.extension.length, 21)
assert.equal(vectors.pairing.reject.length, 4)
assert.equal(vectors.pin_encoding.reject.length, 6)

for (const c of vectors.extension) {
  test(`extension vector: ${c.name}`, () => {
    const pin = decodePin(hex(c.pin))
    assert.ok(pin, 'vector pin decodes')
    const before = bytesToHex(encodePin(pin))
    const reply = c.reply.kind === 'invalid'
      ? { kind: 'invalid' }
      : {
        kind: 'page',
        head: { counter: c.reply.head.counter, digest: hex(c.reply.head.digest) },
        records: c.reply.records.map((r) => decodeRecord(hex(r))),
      }
    const run = () => c.page === 'first'
      ? checkFirstPage(pin, c.pinned_record === null ? null : decodeRecord(hex(c.pinned_record)), reply)
      : checkNextPage(pin, reply)
    if (c.expect.refusal) {
      const refusal = refusalOf(run)
      assert.equal(refusal.code, c.expect.refusal)
      assert.equal(refusal.index, c.expect.index)
    } else {
      const got = run()
      assert.equal(got.kind, c.expect.result)
      assert.equal(bytesToHex(encodePin(got.pin)), c.expect.pin)
    }
    assert.equal(bytesToHex(encodePin(pin)), before, 'the input pin is never mutated')
  })
}

test('pairing vector accepts the confirmed digest', () => {
  const a = vectors.pairing.accept
  assert.equal(bytesToHex(encodePin(pinFromPairing(hex(a.head_record), hex(a.confirmed_digest)))), a.pin)
})

for (const c of vectors.pairing.reject) {
  test(`pairing vector: ${c.name}`, () => {
    const refusal = refusalOf(() => pinFromPairing(hex(c.head_record), hex(c.confirmed_digest)))
    assert.equal(refusal.code, c.refusal)
    assert.equal(refusal.index, undefined)
  })
}

test('pin encoding vector', () => {
  const v = vectors.pin_encoding
  const pin = { counter: BigInt(v.pin.counter), digest: hex(v.pin.digest), key: hex(v.pin.key) }
  assert.equal(bytesToHex(encodePin(pin)), v.encoded)
  assert.equal(encodePin(pin).length, PIN_LEN)
  const back = decodePin(hex(v.encoded))
  assert.equal(back.counter, pin.counter)
  assert.equal(bytesToHex(back.digest), v.pin.digest)
  assert.equal(bytesToHex(back.key), v.pin.key)
})

for (const c of vectors.pin_encoding.reject) {
  test(`pin encoding vector rejects ${c.name}`, () => {
    assert.equal(decodePin(hex(c.hex)), null)
  })
}

// ---- verifyExtension driver, over a locally signed chain ------------------------------------

const TAG = Uint8Array.from('gentle-remote/v1/registry-record', (ch) => ch.charCodeAt(0))
const secret = Uint8Array.from({ length: 32 }, () => 1)
const publicKey = p256.getPublicKey(secret, false)

function u64(n) {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false)
  return out
}

function chainOf(n) {
  const out = []
  let prev = new Uint8Array(32)
  for (let counter = 1; counter <= n; counter++) {
    const prefix = concatBytes(TAG, u64(counter), prev, new Uint8Array(32).fill(counter & 0xff), publicKey)
    const signature = p256.sign(sha256(prefix), secret, { lowS: true, prehash: false }).toCompactRawBytes()
    const bytes = concatBytes(prefix, signature)
    out.push(bytes)
    prev = sha256(bytes)
  }
  return out
}

const b64 = (bytes) => Buffer.from(bytes).toString('base64')
const pinAt = (chain, counter) => pinFromPairing(chain[counter - 1], sha256(chain[counter - 1]))

// A fake host.info: `size` records per page; `claim` overrides the reported head counter.
function fakeHost(chain, { size, claim } = {}) {
  const calls = []
  const call = async (params) => {
    calls.push(params)
    const since = params.since_counter
    const records = chain.slice(since, since + size).map(b64)
    const head = chain[chain.length - 1]
    return {
      head: { counter: claim ?? chain.length, digest: bytesToHex(sha256(head)) },
      records,
      ...(params.include_pinned ? { pinned_record: b64(chain[since - 1]) } : {}),
    }
  }
  return { call, calls }
}

test('driver: a two-page extension returns the new pin', async () => {
  // 299 records after the pin: the host's 256-record page, then the rest.
  const chain = chainOf(300)
  const pin = pinAt(chain, 1)
  const before = bytesToHex(encodePin(pin))
  const host = fakeHost(chain, { size: 256 })
  const got = await verifyExtension(pin, host.call)
  assert.equal(bytesToHex(encodePin(got)), bytesToHex(encodePin(pinAt(chain, 300))))
  assert.deepEqual(host.calls, [{ since_counter: 1, include_pinned: true }, { since_counter: 257 }])
  assert.equal(bytesToHex(encodePin(pin)), before)
})

test('driver: head equal to the pin needs one page', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 3)
  const host = fakeHost(chain, { size: 256 })
  assert.equal(bytesToHex(encodePin(await verifyExtension(pin, host.call))), bytesToHex(encodePin(pin)))
  assert.equal(host.calls.length, 1)
})

test('driver: a host that withholds records on page 2 is refused', async () => {
  const chain = chainOf(300)
  const pin = pinAt(chain, 1)
  const before = bytesToHex(encodePin(pin))
  const real = fakeHost(chain, { size: 256 })
  let n = 0
  const call = async (params) => (n++ === 0 ? real.call(params) : { ...(await real.call(params)), records: [] })
  const refusal = await verifyExtension(pin, call).catch((e) => e)
  assert.ok(refusal instanceof Refusal)
  assert.equal(refusal.code, 'RecordsWithheld')
  assert.equal(bytesToHex(encodePin(pin)), before)
})

test('driver: a host that repeats page 1 is refused on page 2', async () => {
  const chain = chainOf(300)
  const pin = pinAt(chain, 1)
  const real = fakeHost(chain, { size: 256 })
  const call = (params) => real.call({ ...params, since_counter: 1, include_pinned: params.include_pinned })
  const refusal = await verifyExtension(pin, call).catch((e) => e)
  assert.ok(refusal instanceof Refusal)
  assert.equal(refusal.code, 'Chain.CounterGap')
  assert.equal(refusal.index, 0)
})

test('driver: the page count is bounded by the gap to the claimed head', async () => {
  const chain = chainOf(8)
  const pin = pinAt(chain, 1)
  // Claimed gap 999 allows floor(999 / 256) + 1 = 4 pages; one record per page never gets there.
  const host = fakeHost(chain, { size: 1, claim: 1000 })
  const refusal = await verifyExtension(pin, host.call).catch((e) => e)
  assert.ok(refusal instanceof Refusal)
  assert.equal(refusal.code, 'TooManyPages')
  assert.equal(host.calls.length, 4)
})

test('driver: the hard page cap bounds an absurd claimed head', async () => {
  const chain = chainOf(HARD_PAGE_CAP + 5)
  const pin = pinAt(chain, 1)
  const host = fakeHost(chain, { size: 1, claim: 2 ** 40 })
  const refusal = await verifyExtension(pin, host.call).catch((e) => e)
  assert.ok(refusal instanceof Refusal)
  assert.equal(refusal.code, 'TooManyPages')
  assert.equal(host.calls.length, HARD_PAGE_CAP)
})

test('driver: a refusal on page 2 leaves the input pin untouched', async () => {
  const chain = chainOf(300)
  const pin = pinAt(chain, 1)
  const before = bytesToHex(encodePin(pin))
  const real = fakeHost(chain, { size: 256 })
  let n = 0
  const call = async (params) => {
    const reply = await real.call(params)
    if (n++ === 0) return reply
    const tampered = Buffer.from(reply.records[0], 'base64')
    tampered[80] ^= 1 // devices digest: the signature no longer matches
    return { ...reply, records: [tampered.toString('base64'), ...reply.records.slice(1)] }
  }
  const refusal = await verifyExtension(pin, call).catch((e) => e)
  assert.ok(refusal instanceof Refusal)
  assert.equal(refusal.code, 'Chain.BadSignature')
  assert.equal(refusal.index, 0)
  assert.equal(bytesToHex(encodePin(pin)), before)
})

test('driver: `invalid` and other host errors are refused', async () => {
  const pin = pinAt(chainOf(2), 2)
  const invalid = await verifyExtension(pin, async () => ({ error: 'invalid' })).catch((e) => e)
  assert.equal(invalid.code, 'UnknownSince')
  const other = await verifyExtension(pin, async () => ({ error: 'unauthorized' })).catch((e) => e)
  assert.equal(other.code, 'MalformedReply')
})

test('driver: malformed replies are refused', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 1)
  const good = await fakeHost(chain, { size: 256 }).call({ since_counter: 1, include_pinned: true })
  const bad = [
    null,
    { head: good.head },
    { ...good, head: { ...good.head, digest: 'AB' } },
    { ...good, head: { ...good.head, counter: '3' } },
    { ...good, records: ['not base64!'] },
    { ...good, records: [b64(chain[1].slice(1))] },
  ]
  for (const wire of bad) {
    const refusal = await verifyExtension(pin, async () => wire).catch((e) => e)
    assert.ok(refusal instanceof Refusal, JSON.stringify(wire))
    assert.equal(refusal.code, 'MalformedReply')
  }
})

// ---- review R3-001..R3-003 ---------------------------------------------------------------------

const refused = (promise) => promise.then(() => assert.fail('expected a refusal'), (e) => {
  assert.ok(e instanceof Refusal, `expected a Refusal, got ${e}`)
  return e
})

test('driver: a null or absent pinned_record is PinnedRecordMissing', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 1)
  const good = await fakeHost(chain, { size: 256 }).call({ since_counter: 1, include_pinned: true })
  const { pinned_record: _dropped, ...absent } = good
  for (const wire of [{ ...good, pinned_record: null }, absent]) {
    assert.equal((await refused(verifyExtension(pin, async () => wire))).code, 'PinnedRecordMissing')
  }
})

test('driver: a head that changes between pages is HeadChanged', async () => {
  const chain = chainOf(300)
  const pin = pinAt(chain, 1)
  const before = bytesToHex(encodePin(pin))
  const other = bytesToHex(sha256(new Uint8Array([7])))
  const heads = {
    'grows': { counter: 301 },
    'lower': { counter: 299 },
    'same counter, other digest': { digest: other },
  }
  for (const [name, change] of Object.entries(heads)) {
    const real = fakeHost(chain, { size: 256 })
    let n = 0
    const call = async (params) => {
      const reply = await real.call(params)
      return n++ === 0 ? reply : { ...reply, head: { ...reply.head, ...change } }
    }
    const refusal = await refused(verifyExtension(pin, call))
    assert.equal(refusal.code, 'HeadChanged', name)
    assert.equal(real.calls.length, 2, name)
  }
  assert.equal(bytesToHex(encodePin(pin)), before)
})

test('driver: Base64 negatives are MalformedReply', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 1)
  const good = await fakeHost(chain, { size: 256 }).call({ since_counter: 1, include_pinned: true })
  const valid = good.records[0]
  const texts = {
    'invalid alphabet character': `${valid.slice(0, 8)}!${valid.slice(9)}`,
    'url-safe alphabet': valid.replace('+', '-').replace('/', '_') + 'AAA-',
    'non-canonical trailing bits': 'AB==',
    'bad padding': 'A===',
    'padding in the middle': 'AA=A',
    'length not a multiple of 4': valid.slice(0, -1),
    'empty': '',
  }
  for (const [name, text] of Object.entries(texts)) {
    const inRecords = await refused(verifyExtension(pin, async () => ({ ...good, records: [text] })))
    assert.equal(inRecords.code, 'MalformedReply', `records: ${name}`)
    const inPinned = await refused(verifyExtension(pin, async () => ({ ...good, pinned_record: text })))
    assert.equal(inPinned.code, 'MalformedReply', `pinned_record: ${name}`)
  }
})

test('driver: a malformed pinned_record is MalformedReply', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 1)
  const good = await fakeHost(chain, { size: 256 }).call({ since_counter: 1, include_pinned: true })
  for (const pinned of [b64(chain[0].slice(1)), 5, b64(new Uint8Array(233))]) {
    const refusal = await refused(verifyExtension(pin, async () => ({ ...good, pinned_record: pinned })))
    assert.equal(refusal.code, 'MalformedReply')
  }
})

test('driver: PinUnsupported is refused before any call', async () => {
  const chain = chainOf(2)
  const good = pinAt(chain, 1)
  for (const counter of [0n, BigInt(Number.MAX_SAFE_INTEGER) + 1n]) {
    let calls = 0
    const refusal = await refused(verifyExtension({ ...good, counter }, async () => { calls++ }))
    assert.equal(refusal.code, 'PinUnsupported')
    assert.equal(calls, 0)
  }
})

test('driver: more than the maximum records per reply is MalformedReply', async () => {
  const chain = chainOf(3)
  const pin = pinAt(chain, 1)
  const good = await fakeHost(chain, { size: 256 }).call({ since_counter: 1, include_pinned: true })
  const refusal = await refused(verifyExtension(pin, async () => ({ ...good, records: Array(257).fill(good.records[0]) })))
  assert.equal(refusal.code, 'MalformedReply')
})
