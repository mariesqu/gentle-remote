// Signed phone requests: a port of crates/phone-request (PROTOCOL "Signed phone requests").
// Every message and digest is a sequence of fields, each a 4-byte big-endian length then its bytes,
// domain tag first. Integers are 8 bytes big-endian; text is UTF-8. Pure functions, no I/O.
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { concatBytes, hexToBytes } from '@noble/hashes/utils'

// Exact DER header of a P-256 SPKI, including the uncompressed point marker (same as connection-proof.ts;
// not imported so this module also loads under the Node test runner, which needs file extensions).
const P256_SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d03010703420004'

export const DOMAIN_PROMPT = 'gentle-remote/v1/session.prompt'
export const DOMAIN_RESPOND = 'gentle-remote/v1/permission.respond'
export const DOMAIN_APPROVAL = 'gentle-remote/v1/approval-content'

const utf8 = new TextEncoder()

export type RequestErrorCode = 'BadToolRequest' | 'BadAskUser' | 'BadDecision'
export type VerifyErrorCode = 'BadKey' | 'BadEncoding' | 'HighS' | 'BadSignature'

/** A malformed request (not a signature failure); `message` is the code. */
export class RequestError extends Error {
  constructor(readonly code: RequestErrorCode) {
    super(code)
    this.name = 'RequestError'
  }
}

export interface PromptFields {
  /** The 32 raw bytes of the pinned host identity fingerprint. */
  hostFingerprint: Uint8Array
  sessionId: string
  epoch: string
  revision: number | bigint
  /** The text enters the message only as SHA-256(text). */
  text: string
  expires: number | bigint
  idem: string
}

/** The displayed content of a pending request, exactly as the phone shows it. */
export interface ApprovalContent {
  requestId: string
  kind: 'tool' | 'ask_user'
  tool: string | null
  title: string
  message: string
  options: readonly string[]
}

export type Decision = { kind: 'allow_once' } | { kind: 'deny' } | { kind: 'answer'; index: number }

export interface RespondFields {
  hostFingerprint: Uint8Array
  sessionId: string
  epoch: string
  revision: number | bigint
  requestId: string
  /** 32 raw bytes. */
  hostNonce: Uint8Array
  /** 32 raw bytes: the approval digest of the displayed content. */
  digest: Uint8Array
  decision: Decision
  expires: number | bigint
  idem: string
}

function fixed(bytes: Uint8Array, length: number, name: string): Uint8Array {
  if (bytes.length !== length) throw new RangeError(`${name} must be ${length} bytes`)
  return bytes
}

function u64(value: number | bigint, name: string): Uint8Array {
  const n = BigInt(value)
  if (n < 0n || n >= 1n << 64n) throw new RangeError(`${name} is not a u64`)
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, n)
  return out
}

/** Each field as a 4-byte big-endian length then its bytes. */
function fields(parts: readonly Uint8Array[]): Uint8Array {
  return concatBytes(...parts.flatMap(part => {
    const length = new Uint8Array(4)
    new DataView(length.buffer).setUint32(0, part.length)
    return [length, part]
  }))
}

/** The bytes the phone signs for `session.prompt`. */
export function promptMessage(f: PromptFields): Uint8Array {
  return fields([
    utf8.encode(DOMAIN_PROMPT),
    fixed(f.hostFingerprint, 32, 'hostFingerprint'),
    utf8.encode(f.sessionId),
    utf8.encode(f.epoch),
    u64(f.revision, 'revision'),
    sha256(utf8.encode(f.text)),
    u64(f.expires, 'expires'),
    utf8.encode(f.idem),
  ])
}

/** The bytes the phone signs for `permission.respond`. */
export function respondMessage(f: RespondFields): Uint8Array {
  return fields([
    utf8.encode(DOMAIN_RESPOND),
    fixed(f.hostFingerprint, 32, 'hostFingerprint'),
    utf8.encode(f.sessionId),
    utf8.encode(f.epoch),
    u64(f.revision, 'revision'),
    utf8.encode(f.requestId),
    fixed(f.hostNonce, 32, 'hostNonce'),
    fixed(f.digest, 32, 'digest'),
    utf8.encode(decisionWire(f.decision)),
    u64(f.expires, 'expires'),
    utf8.encode(f.idem),
  ])
}

/** The approval content digest the bridge emits and the phone recomputes from what it displays. */
export function approvalDigest(c: ApprovalContent): Uint8Array {
  if (c.kind === 'tool') {
    if (!c.tool || c.options.length > 0) throw new RequestError('BadToolRequest')
  } else if (c.tool !== null || c.options.length === 0) {
    throw new RequestError('BadAskUser')
  }
  return sha256(fields([
    utf8.encode(DOMAIN_APPROVAL),
    utf8.encode(c.requestId),
    utf8.encode(c.kind),
    utf8.encode(c.tool ?? ''),
    utf8.encode(c.title),
    utf8.encode(c.message),
    fields(c.options.map(option => utf8.encode(option))),
  ]))
}

/** The wire form: `allow_once`, `deny` or `answer:<index>`. */
export function decisionWire(d: Decision): string {
  return d.kind === 'answer' ? `answer:${d.index}` : d.kind
}

/** Parses the one canonical wire form of each decision. */
export function parseDecision(wire: string): Decision {
  if (wire === 'allow_once') return { kind: 'allow_once' }
  if (wire === 'deny') return { kind: 'deny' }
  if (wire.startsWith('answer:')) {
    const index = wire.slice('answer:'.length)
    if (/^(0|[1-9][0-9]*)$/.test(index) && Number(index) <= 0xffff_ffff) {
      return { kind: 'answer', index: Number(index) }
    }
  }
  throw new RequestError('BadDecision')
}

/** Throws `BadDecision` unless this decision is an answer the request allows. */
export function decisionFits(d: Decision, c: ApprovalContent): void {
  const ok = c.kind === 'tool'
    ? d.kind === 'allow_once' || d.kind === 'deny'
    : d.kind === 'answer' && Number.isSafeInteger(d.index) && d.index >= 0 && d.index < c.options.length
  if (!ok) throw new RequestError('BadDecision')
}

/**
 * Checks `derHex` over `message` with the SPKI hex `spkiHex`: ECDSA P-256 over SHA-256, one strict
 * minimal DER form, low-S only. Returns null when valid, else the reason (same order as the Rust
 * `verify`: key, encoding, high S, signature).
 */
export function verifyPhoneSignature(spkiHex: string, message: Uint8Array, derHex: string): VerifyErrorCode | null {
  if (spkiHex.length !== 182 || !spkiHex.toLowerCase().startsWith(P256_SPKI_PREFIX)) return 'BadKey'
  let point: Uint8Array
  try {
    point = hexToBytes(spkiHex.slice(P256_SPKI_PREFIX.length - 2))
    p256.ProjectivePoint.fromHex(point).assertValidity()
  } catch {
    return 'BadKey'
  }
  let signature
  try {
    signature = p256.Signature.fromDER(derHex)
    if (signature.toDERHex() !== derHex.toLowerCase()) return 'BadEncoding'
  } catch {
    return 'BadEncoding'
  }
  if (signature.hasHighS()) return 'HighS'
  return p256.verify(signature.toBytes('der'), sha256(message), point, { format: 'der', lowS: true, prehash: false }) ? null : 'BadSignature'
}
