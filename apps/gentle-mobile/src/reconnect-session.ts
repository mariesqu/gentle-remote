import { decodeCanonicalBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { loadPin, PinStoreError, savePin, serialized } from './pin-store'
import type { PairedRecord } from './pairing-registration'
import { connect, ReconnectError, type HostInfoPageParams, type Reconnected, type ReconnectOptions } from './reconnect'
import { pinFromPairing, Refusal, verifyExtension, type Pin, type RefusalCode } from './registry-pin'

export type SessionHead = { counter: number; digest: string }

/** What a reconnect with the registry pin check came to. Only `ready` hands out the connection; every
 * other result has closed it, and none of them changed the stored pin except `ready` (first or advanced).
 * Transport failures that precede the check (`repair_needed`, `relay_refused`, `proof_refused`, ...) are
 * thrown as ReconnectError by `connect` and are not caught here. */
export type SessionResult =
  | { kind: 'ready'; conn: Reconnected; head: SessionHead; pinned: 'first' | 'advanced' | 'kept' }
  /** The Mac's registry head does not extend the stored pin (or the pin cannot be read, or the host's
   * answer was malformed): refused, the old pin kept, no automatic retry. */
  | { kind: 'trust_list_changed'; code: RefusalCode | PinStoreError['code'] | 'NoConfirmedHead' }
  /** Try again on the next reconnect: the head moved while paging, or the check failed for a transient reason. */
  | { kind: 'retry'; why: 'head_changed' | 'transient'; error?: Error }

export type SessionOptions = ReconnectOptions & { connect?: typeof connect }

const headOf = (pin: Pin): SessionHead => ({ counter: Number(pin.counter), digest: bytesToHex(pin.digest) })

// The `call` shape verifyExtension expects: the host's `invalid` answer is data, anything else is thrown.
const asCall = (conn: Reconnected) => async (params: HostInfoPageParams): Promise<unknown> => {
  try { return await conn.hostInfoPage(params) } catch (error) {
    if (error instanceof ReconnectError && error.code === 'host_error' && error.detail === 'invalid') return { error: 'invalid' }
    throw error
  }
}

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

async function check(
  record: Pick<PairedRecord, 'conn' | 'head'>, conn: Reconnected,
): Promise<Omit<Extract<SessionResult, { kind: 'ready' }>, 'conn'> | Exclude<SessionResult, { kind: 'ready' }>> {
  const alias = record.conn!
  const call = asCall(conn)
  const stored = await loadPin(alias)
  if (stored) {
    const next = await verifyExtension(stored, call)
    const advanced = next.counter > stored.counter
    if (advanced) await savePin(alias, next)
    return { kind: 'ready', head: headOf(next), pinned: advanced ? 'advanced' : 'kept' }
  }
  // Slice B replaces this with `needs_confirmation` for a record that never learned its head.
  if (!record.head) return { kind: 'trust_list_changed', code: 'NoConfirmedHead' }
  const next = await firstPin(record.head, call)
  await savePin(alias, next)
  return { kind: 'ready', head: headOf(next), pinned: 'first' }
}

/** Reconnect to a paired Mac and check its registry head against the phone's pin before any session data
 * flows (S10, S12). Reconnects of one connection alias run one at a time. */
export async function reconnectSession(
  record: Pick<PairedRecord, 'conn' | 'host' | 'head'>, options: SessionOptions = {},
): Promise<SessionResult> {
  const { connect: dial = connect, ...rest } = options
  if (!record.conn) throw new ReconnectError('repair_needed', 'This phone was paired before reconnect existed; pair it again')
  return serialized(record.conn, async () => {
    const conn = await dial(record, rest)
    let outcome: Awaited<ReturnType<typeof check>>
    try { outcome = await check(record, conn) } catch (error) {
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
