import { decodeCanonicalBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { loadPin, PinStoreError, savePin, serialized } from './pin-store'
import { loadRecords, updateRecord, type PairedRecord } from './pairing-registration'
import { connect, ReconnectError, type HostInfoPageParams, type Reconnected, type ReconnectOptions } from './reconnect'
import { pinFromPairing, Refusal, verifyExtension, type Pin, type RefusalCode } from './registry-pin'

export type SessionHead = { counter: number; digest: string }

/** What a reconnect with the registry pin check came to. Only `ready` hands out the connection; every
 * other result has closed it (or never opened it), and none of them changed the stored pin except `ready`
 * (first or advanced). Transport failures that precede the check (`repair_needed`, `relay_refused`, ...)
 * are thrown as ReconnectError by `connect` and are not caught here; `proof_refused` is the exception:
 * it revokes the record and is the `revoked` result. */
export type SessionResult =
  /** `promoted`: this reconnect turned an `unconfirmed` record into an `activated` one. */
  | { kind: 'ready'; conn: Reconnected; head: SessionHead; pinned: 'first' | 'advanced' | 'kept'; promoted: boolean }
  /** The host refused the device proof (or the record is already revoked): never dialled again until
   * `clearRevoked`. Nothing is deleted. */
  | { kind: 'revoked'; message: string }
  /** No pin and no head to bind one to: the host's head record, for the owner to compare with the digest
   * the Mac shows, then `confirmPin`. */
  | { kind: 'needs_confirmation'; head: SessionHead; headRecord: Uint8Array }
  /** The Mac's registry head does not extend the stored pin (or the pin cannot be read, or the host's
   * answer was malformed): refused, the old pin kept, no automatic retry. */
  | { kind: 'trust_list_changed'; code: RefusalCode | PinStoreError['code'] | 'StoredHeadCorrupt' }
  /** Try again on the next reconnect: the head moved while paging, or the check failed for a transient reason. */
  | { kind: 'retry'; why: 'head_changed' | 'transient'; error?: Error }

export type SessionOptions = ReconnectOptions & { connect?: typeof connect }

const headOf = (pin: Pin): SessionHead => ({ counter: Number(pin.counter), digest: bytesToHex(pin.digest) })

// The `call` shape verifyExtension expects: the host's `invalid` answer is data. Any other answer that is
// not a valid page (another host error, a reply that fails its schema) is a final `MalformedReply`; a
// failing link (`timeout`, `closed`, ...) is thrown as it is and retried.
const asCall = (conn: Reconnected) => async (params: HostInfoPageParams): Promise<unknown> => {
  try { return await conn.hostInfoPage(params) } catch (error) {
    if (error instanceof ReconnectError && error.code === 'host_error' && error.detail === 'invalid') return { error: 'invalid' }
    if (error instanceof ReconnectError && (error.code === 'host_error' || error.code === 'protocol')) throw new Refusal('MalformedReply')
    throw error
  }
}

const validHead = (head: NonNullable<PairedRecord['head']>) =>
  /^[0-9a-f]{64}$/.test(head.digest) && Number.isSafeInteger(head.counter) && head.counter >= 1

// First pin: the record at the counter pairing reported, accepted only if its digest is the one pairing
// reported, then extended to the current head through the signed chain.
async function firstPin(head: NonNullable<PairedRecord['head']>, call: ReturnType<typeof asCall>): Promise<Pin> {
  const page = await call({ since_counter: head.counter, include_pinned: true }) as { error?: unknown; pinned_record?: string | null }
  if (page.error !== undefined) throw new Refusal('UnknownSince')
  if (page.pinned_record == null) throw new Refusal('PinnedRecordMissing')
  const record = decodeCanonicalBase64Bytes(page.pinned_record)
  if (!record) throw new Refusal('MalformedReply')
  const pin = pinFromPairing(record, hexToBytes(head.digest))
  if (pin.counter !== BigInt(head.counter)) throw new Refusal('PinnedRecordMismatch')
  return verifyExtension(pin, call)
}

// The pin step: verify (and store) the head, or ask for the head record when there is nothing to bind to.
// A reconnect that was stopped (Forget, or the dial deadline) writes nothing more.
const notAborted = (signal?: AbortSignal) => { if (signal?.aborted) throw new Error('aborted') }

async function pinStep(
  record: Pick<PairedRecord, 'conn' | 'head'>, call: ReturnType<typeof asCall>, signal?: AbortSignal,
): Promise<{ head: SessionHead; pinned: 'first' | 'advanced' | 'kept' } | Extract<SessionResult, { kind: 'needs_confirmation' | 'trust_list_changed' }>> {
  const alias = record.conn!
  const stored = await loadPin(alias)
  if (stored) {
    const next = await verifyExtension(stored, call)
    const advanced = next.counter > stored.counter
    if (advanced) { notAborted(signal); await savePin(alias, next) }
    return { head: headOf(next), pinned: advanced ? 'advanced' : 'kept' }
  }
  if (!record.head) return needsConfirmation(call)
  // A stored head that cannot be a head never gets better by retrying: the phone must pair again.
  if (!validHead(record.head)) return { kind: 'trust_list_changed', code: 'StoredHeadCorrupt' }
  const next = await firstPin(record.head, call)
  notAborted(signal)
  await savePin(alias, next)
  return { head: headOf(next), pinned: 'first' }
}

async function needsConfirmation(call: ReturnType<typeof asCall>): Promise<Extract<SessionResult, { kind: 'needs_confirmation' }>> {
  const page = await call({ include_head: true }) as { error?: unknown; head_record?: string }
  if (page.error !== undefined || page.head_record === undefined) throw new Refusal('MalformedReply')
  const headRecord = decodeCanonicalBase64Bytes(page.head_record)
  const head = (page as { head?: SessionHead }).head
  if (!headRecord || !head) throw new Refusal('MalformedReply')
  // The record must be the head the host names (digest and counter); the owner still confirms the digest.
  const pin = pinFromPairing(headRecord, hexToBytes(head.digest))
  if (pin.counter !== BigInt(head.counter)) throw new Refusal('MalformedReply')
  return { kind: 'needs_confirmation', head: headOf(pin), headRecord }
}

// Pin first, then promote: both are idempotent, so a crash between them is repaired by the next reconnect
// (which verifies a zero-length extension and promotes).
async function check(
  record: Pick<PairedRecord, 'conn' | 'head'>, state: PairedRecord['state'], conn: Reconnected, signal?: AbortSignal,
): Promise<Omit<Extract<SessionResult, { kind: 'ready' }>, 'conn'> | Exclude<SessionResult, { kind: 'ready' } | { kind: 'revoked' }>> {
  const step = await pinStep(record, asCall(conn), signal)
  if ('kind' in step) return step
  const promoted = state === 'unconfirmed'
  if (promoted) notAborted(signal)
  if (promoted) await updateRecord(record.conn!, { state: 'activated' })
  return { kind: 'ready', ...step, promoted }
}

export const REVOKED_MESSAGE = 'The Mac no longer accepts this phone. Try again, or pair it again.'

/** Let a revoked record be dialled again (T14c's "Try again"). It comes back `unconfirmed`, so the next
 * reconnect re-proves the device and only then activates it. False when the record is not revoked. */
export function clearRevoked(conn: string): Promise<boolean> {
  return serialized(conn, async () => {
    if ((await loadRecords()).find(r => r.conn === conn)?.state !== 'revoked') return false
    await updateRecord(conn, { state: 'unconfirmed' })
    return true
  })
}

/** The owner compared the digest the Mac shows with the one the phone fetched: pin the head record if
 * it matches (`ConfirmedDigestMismatch` otherwise; nothing is stored). `shownDigest` is bytes or hex. */
export function confirmPin(
  conn: string, result: Extract<SessionResult, { kind: 'needs_confirmation' }>, shownDigest: Uint8Array | string,
): Promise<SessionHead> {
  return serialized(conn, async () => {
    let digest: Uint8Array
    try { digest = typeof shownDigest === 'string' ? hexToBytes(shownDigest) : shownDigest } catch { throw new Refusal('ConfirmedDigestMismatch') }
    const pin = pinFromPairing(result.headRecord, digest)
    await savePin(conn, pin)
    return headOf(pin)
  })
}

/** Reconnect to a paired Mac and check its registry head against the phone's pin before any session data
 * flows (S10, S12). Reconnects of one connection alias run one at a time. */
export async function reconnectSession(
  record: Pick<PairedRecord, 'conn' | 'host' | 'head' | 'state'>, options: SessionOptions = {},
): Promise<SessionResult> {
  const { connect: dial = connect, ...rest } = options
  if (!record.conn) throw new ReconnectError('repair_needed', 'This phone was paired before reconnect existed; pair it again')
  const alias = record.conn
  return serialized(alias, async () => {
    // The stored state wins over the caller's copy: a revoked phone is never dialled.
    const state = (await loadRecords()).find(r => r.conn === alias)?.state ?? record.state
    if (state === 'revoked') return { kind: 'revoked', message: REVOKED_MESSAGE }
    let conn: Reconnected
    try { conn = await dial(record, rest) } catch (error) {
      if (!(error instanceof ReconnectError) || error.code !== 'proof_refused') throw error
      // Best effort: the refusal is the answer even if the mark could not be written; the next dial asks again.
      await updateRecord(alias, { state: 'revoked' }).catch(() => {})
      return { kind: 'revoked', message: REVOKED_MESSAGE }
    }
    let outcome: Awaited<ReturnType<typeof check>>
    try { outcome = await check(record, state, conn, rest.signal) } catch (error) {
      conn.close()
      if (error instanceof Refusal) {
        return error.code === 'HeadChanged' ? { kind: 'retry', why: 'head_changed' } : { kind: 'trust_list_changed', code: error.code }
      }
      if (error instanceof PinStoreError) return { kind: 'trust_list_changed', code: error.code }
      return { kind: 'retry', why: 'transient', ...(error instanceof Error && { error }) }
    }
    if (outcome.kind !== 'ready') conn.close()
    return outcome.kind === 'ready' ? { ...outcome, conn } : outcome
  })
}
