// Phone registry pin verifier (T25b). Mirrors crates/phone-pin and crates/registry exactly
// (PROTOCOL "Registry head and phone pin", ADR-0016): pure functions over decoded inputs, no
// storage and no reconnect wiring. The caller stores a Pin and replaces it only with the Pin a
// successful check returns; every check takes the pin by value and never mutates it.
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { hexToBytes } from '@noble/hashes/utils'

export const RECORD_LEN = 233
export const SIGNED_LEN = 169
export const PIN_LEN = 106
export const MAX_HOST_INFO_RECORDS = 256
/** Hard ceiling on pages, above the 4 MiB registry cap (about 72 pages). */
export const HARD_PAGE_CAP = 100
const PIN_VERSION = 1
const TAG = Uint8Array.from('gentle-remote/v1/registry-record', ch => ch.charCodeAt(0))
const U64_MASK = (1n << 64n) - 1n

export interface Pin {
  readonly counter: bigint
  readonly digest: Uint8Array
  /** 65-byte uncompressed SEC1 point of the pinned record's key. */
  readonly key: Uint8Array
}

export interface RegistryRecord {
  readonly counter: bigint
  readonly prev: Uint8Array
  readonly devices: Uint8Array
  readonly key: Uint8Array
  readonly signature: Uint8Array
  /** The canonical 233 bytes the record was decoded from. */
  readonly bytes: Uint8Array
}

export interface Head {
  readonly counter: number | bigint
  readonly digest: Uint8Array
}

/** What the host answered to a `host.info` call carrying `since_counter`. */
export type Reply =
  | { readonly kind: 'invalid' }
  | { readonly kind: 'page'; readonly head: Head; readonly records: readonly RegistryRecord[] }

export type Checked = { readonly kind: 'done' | 'more'; readonly pin: Pin }

export type RefusalCode =
  | 'BadRecord.BadTag' | 'BadRecord.BadLength' | 'BadRecord.BadPoint'
  | 'ConfirmedDigestMismatch' | 'UnknownSince' | 'PinnedRecordMissing' | 'PinnedRecordMismatch'
  | 'LowerCounter' | 'RecordsWithheld' | 'BeyondHead' | 'HeadDigestMismatch'
  | 'Chain.CounterGap' | 'Chain.PrevMismatch' | 'Chain.WrongSigner' | 'Chain.BadSignature' | 'Chain.HighS'
  // Driver-only refusals (no Rust counterpart): see verifyExtension.
  | 'MalformedReply' | 'NoProgress' | 'TooManyPages' | 'PinUnsupported' | 'HeadChanged'

/** A final refusal of the host: no retry, no re-pin. `code` equals the vector `refusal` string. */
export class Refusal extends Error {
  readonly code: RefusalCode
  /** Position of the failing record in the page (chain errors only). */
  readonly index?: number
  constructor(code: RefusalCode, index?: number) {
    super(index === undefined ? code : `${code} at record ${index}`)
    this.name = 'Refusal'
    this.code = code
    if (index !== undefined) this.index = index
  }
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

function isPoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 65 || bytes[0] !== 0x04) return false
  try {
    p256.ProjectivePoint.fromHex(bytes).assertValidity()
    return true
  } catch {
    return false
  }
}

function u64be(bytes: Uint8Array): bigint {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.length).getBigUint64(0, false)
}

/** Strict decoding of the 233-byte canonical record. */
export function decodeRecord(bytes: Uint8Array): RegistryRecord {
  if (bytes.length !== RECORD_LEN) throw new Refusal('BadRecord.BadLength')
  if (!same(bytes.subarray(0, 32), TAG)) throw new Refusal('BadRecord.BadTag')
  const key = bytes.slice(104, SIGNED_LEN)
  if (!isPoint(key)) throw new Refusal('BadRecord.BadPoint')
  return {
    counter: u64be(bytes.subarray(32, 40)),
    prev: bytes.slice(40, 72),
    devices: bytes.slice(72, 104),
    key,
    signature: bytes.slice(SIGNED_LEN),
    bytes: bytes.slice(),
  }
}

/** Head digest: SHA-256 of all 233 bytes. */
export function recordDigest(record: RegistryRecord): Uint8Array {
  return sha256(record.bytes)
}

export function encodePin(pin: Pin): Uint8Array {
  const out = new Uint8Array(PIN_LEN)
  out[0] = PIN_VERSION
  new DataView(out.buffer).setBigUint64(1, pin.counter, false)
  out.set(pin.digest, 9)
  out.set(pin.key, 41)
  return out
}

/** Strict decoding of encodePin; null for any other version, length or key. */
export function decodePin(bytes: Uint8Array): Pin | null {
  if (bytes.length !== PIN_LEN || bytes[0] !== PIN_VERSION) return null
  const key = bytes.slice(41)
  if (!isPoint(key)) return null
  return { counter: u64be(bytes.subarray(1, 9)), digest: bytes.slice(9, 41), key }
}

function pinOf(record: RegistryRecord): Pin {
  return { counter: record.counter, digest: recordDigest(record), key: record.key.slice() }
}

/** Pin at pairing: accept the record's key only if its digest equals the operator-confirmed one. */
export function pinFromPairing(headRecord: Uint8Array, confirmedDigest: Uint8Array): Pin {
  if (!same(sha256(headRecord), confirmedDigest)) throw new Refusal('ConfirmedDigestMismatch')
  return pinOf(decodeRecord(headRecord))
}

/** Check one record against the previous head: counter, prev, high-S, signer rule, signature. */
function checkRecord(index: number, rec: RegistryRecord, prev: Pin): void {
  const want = (prev.counter + 1n) & U64_MASK
  if (rec.counter !== want || want === 0n) throw new Refusal('Chain.CounterGap', index)
  if (!same(rec.prev, prev.digest)) throw new Refusal('Chain.PrevMismatch', index)
  let sig
  try {
    sig = p256.Signature.fromCompact(rec.signature)
  } catch {
    throw new Refusal('Chain.BadSignature', index)
  }
  // High-S is reported before the signature is verified.
  if (sig.hasHighS()) throw new Refusal('Chain.HighS', index)
  const digest = sha256(rec.bytes.subarray(0, SIGNED_LEN))
  const verifies = (key: Uint8Array) => {
    try {
      return p256.verify(rec.signature, digest, key, { lowS: true, prehash: false })
    } catch {
      return false
    }
  }
  if (verifies(prev.key)) return
  if (!same(prev.key, rec.key) && verifies(rec.key)) throw new Refusal('Chain.WrongSigner', index)
  throw new Refusal('Chain.BadSignature', index)
}

/** Later page (no pinned record): `cursor` is the last verified head; continuity is by `prev`. */
export function checkNextPage(cursor: Pin, reply: Reply): Checked {
  if (reply.kind === 'invalid') throw new Refusal('UnknownSince')
  const headCounter = BigInt(reply.head.counter)
  if (headCounter < cursor.counter) throw new Refusal('LowerCounter')
  const records = reply.records
  let head: Pin = { counter: cursor.counter, digest: cursor.digest, key: cursor.key }
  records.forEach((rec, index) => {
    checkRecord(index, rec, head)
    head = pinOf(rec)
  })
  if (head.counter > headCounter) throw new Refusal('BeyondHead')
  if (head.counter < headCounter) {
    if (records.length === 0) throw new Refusal('RecordsWithheld')
    return { kind: 'more', pin: head }
  }
  if (!same(head.digest, reply.head.digest)) throw new Refusal('HeadDigestMismatch')
  return { kind: 'done', pin: head }
}

/** First page (`include_pinned` set, `since_counter` = pin counter). */
export function checkFirstPage(pin: Pin, pinnedRecord: RegistryRecord | null | undefined, reply: Reply): Checked {
  if (reply.kind === 'invalid') throw new Refusal('UnknownSince')
  if (BigInt(reply.head.counter) < pin.counter) throw new Refusal('LowerCounter')
  if (!pinnedRecord) throw new Refusal('PinnedRecordMissing')
  if (pinnedRecord.counter !== pin.counter
    || !same(recordDigest(pinnedRecord), pin.digest)
    || !same(pinnedRecord.key, pin.key)) throw new Refusal('PinnedRecordMismatch')
  return checkNextPage(pin, reply)
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

/** Strict padded standard Base64 (the encoding of `records` and `pinned_record`). */
function fromBase64(text: unknown): Uint8Array {
  if (typeof text !== 'string' || text.length === 0 || text.length % 4 !== 0) throw new Refusal('MalformedReply')
  const pad = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0
  const out = new Uint8Array((text.length / 4) * 3 - pad)
  let acc = 0
  let bits = 0
  let at = 0
  for (let i = 0; i < text.length - pad; i++) {
    const v = B64.indexOf(text[i])
    if (v < 0) throw new Refusal('MalformedReply')
    acc = (acc << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[at++] = (acc >> bits) & 0xff
      acc &= (1 << bits) - 1
    }
  }
  // Canonical form: the unused trailing bits must be zero.
  if (acc !== 0) throw new Refusal('MalformedReply')
  return out
}

function decodeWireRecord(text: unknown): RegistryRecord {
  const bytes = fromBase64(text)
  try {
    return decodeRecord(bytes)
  } catch {
    throw new Refusal('MalformedReply')
  }
}

function parseWire(wire: unknown, wantPinned: boolean): { reply: Reply; pinned: RegistryRecord | null } {
  const obj = wire as Record<string, unknown> | null
  if (typeof obj !== 'object' || obj === null) throw new Refusal('MalformedReply')
  if ('error' in obj) {
    if (obj.error === 'invalid') return { reply: { kind: 'invalid' }, pinned: null }
    throw new Refusal('MalformedReply')
  }
  const head = obj.head as Record<string, unknown> | null
  const raw = obj.records
  if (typeof head !== 'object' || head === null || !Array.isArray(raw)) throw new Refusal('MalformedReply')
  const counter = head.counter
  const digest = head.digest
  if (typeof counter !== 'number' || !Number.isSafeInteger(counter) || counter < 0) throw new Refusal('MalformedReply')
  if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Refusal('MalformedReply')
  if (raw.length > MAX_HOST_INFO_RECORDS) throw new Refusal('MalformedReply')
  // JSON null is an absent pinned_record (PinnedRecordMissing), not a malformed one.
  const pinned = wantPinned && obj.pinned_record != null ? decodeWireRecord(obj.pinned_record) : null
  return {
    reply: { kind: 'page', head: { counter, digest: hexToBytes(digest) }, records: raw.map(decodeWireRecord) },
    pinned,
  }
}

/**
 * Page through `call` (the `host.info` params in, the parsed JSON `result` or `{error}` out)
 * until the chain reaches the reported head, and return the new pin; the input pin is never
 * changed. Pages are bounded by (head − pin counter) / 256 + 1 and by HARD_PAGE_CAP, and a page
 * that does not advance the cursor is refused.
 *
 * The head reported on page 1 is the target of the whole verification: a later page that reports
 * another head (counter or digest, higher or lower) is refused with HeadChanged, which keeps the
 * page budget valid. The phone retries the whole verification on its next reconnect.
 */
export async function verifyExtension(
  pin: Pin,
  call: (params: { since_counter: number; include_pinned?: true }) => Promise<unknown>,
): Promise<Pin> {
  if (pin.counter < 1n || pin.counter > BigInt(Number.MAX_SAFE_INTEGER)) throw new Refusal('PinUnsupported')
  let cursor: Pin = pin
  let maxPages = HARD_PAGE_CAP
  let firstHead: Head | null = null
  for (let page = 0; page < maxPages; page++) {
    const first = page === 0
    const wire = await call(first
      ? { since_counter: Number(cursor.counter), include_pinned: true }
      : { since_counter: Number(cursor.counter) })
    const { reply, pinned } = parseWire(wire, first)
    if (!first && reply.kind === 'page' && firstHead
      && (BigInt(reply.head.counter) !== BigInt(firstHead.counter) || !same(reply.head.digest, firstHead.digest))) {
      throw new Refusal('HeadChanged')
    }
    const checked = first ? checkFirstPage(pin, pinned, reply) : checkNextPage(cursor, reply)
    if (first && reply.kind === 'page') {
      firstHead = reply.head
      const gap = BigInt(reply.head.counter) - pin.counter
      const bound = Number(gap / BigInt(MAX_HOST_INFO_RECORDS)) + 1
      maxPages = Math.min(bound, HARD_PAGE_CAP)
    }
    if (checked.kind === 'done') return checked.pin
    if (checked.pin.counter <= cursor.counter) throw new Refusal('NoProgress')
    cursor = checked.pin
  }
  throw new Refusal('TooManyPages')
}
