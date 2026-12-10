import { decodeCanonicalBase64Bytes, encodeBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { hexToBytes } from '@noble/hashes/utils'
import { z } from 'zod'
import { connectionProof, keystore } from './keystore'
import { setTimer } from './native-timers'
import { openChannel, PairingError, type Options } from './pairing-transport'
import type { PairedRecord } from './pairing-registration'
import { resumeTokenFor } from './resume-credential'

/** `repair_needed`: nothing to dial with (no host data or resume token on the record, or the connection
 * key is gone); the phone must pair again. `relay_refused`: the relay did not accept the resume
 * credential (close code 4401, or a hello of the wrong kind). `host_offline`: the relay refused for another
 * reason (4404 host offline, 4408, 4409, 4429, 4503): not a credential problem, so back off and retry; the
 * relay's code is in `detail`. `proof_refused`: the host answered the device proof with `unauthorized`. */
export type ReconnectErrorCode =
  | 'repair_needed' | 'relay_refused' | 'host_offline' | 'proof_refused' | 'protocol' | 'timeout' | 'closed' | 'key_unavailable' | 'host_error'

export class ReconnectError extends Error {
  /** `host_error`: the host's own short error code (`invalid`, `not_found`, `busy`, `unauthorized`).
   * `host_offline` and a coded `relay_refused`: the relay's close code, as text (`4404`). */
  readonly detail?: string
  constructor(readonly code: ReconnectErrorCode, message: string, detail?: string) {
    super(message)
    this.detail = detail
  }
}

export type PushFrame = { event: string; [key: string]: unknown }
export type ReconnectOptions = Pick<Options, 'createSocket' | 'handshakeTimeoutMs'> & {
  /** Aborting ends the dial (or the live connection) by closing its socket; the dial then rejects as `closed`. */
  signal?: AbortSignal
  /** Deadline for each request's reply. */
  requestTimeoutMs?: number
  /** With no frame received for this long (default 25 s) and no request pending, probe with `host.info`. */
  idleProbeMs?: number
  /** Without any frame this long after the probe (default 10 s) the connection ends with `timeout`. */
  probeTimeoutMs?: number
  /** Every sealed frame with an `event` key, including `keepalive`, in arrival order. */
  onPush?: (frame: PushFrame) => void
  /** Once, when the connection ends for any reason but a local `close()`. */
  onClose?: (reason: ReconnectError) => void
}

const REFUSED = 'Relay did not accept the reconnect credential'
/** `BAD_OUTER_CREDENTIAL` in the relay contract's close-codes.ts: the only code that means the credential is bad. */
const BAD_OUTER_CREDENTIAL = 4401
const HANDSHAKE_TIMEOUT = 'Reconnect handshake timed out'
const REPLY_TIMEOUT = 'Reconnect reply timed out'

/** Settle with `promise`, or reject with a `timeout` error once `deadline` passes. */
function before<T>(promise: Promise<T>, deadline: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const cancel = setTimer(() => reject(new ReconnectError('timeout', HANDSHAKE_TIMEOUT)), Math.max(0, deadline - Date.now()))
    promise.then(value => { cancel(); resolve(value) }, error => { cancel(); reject(error) })
  })
}
// The host's worst burst while the reader decrypts: 4 subscriptions x 64 queued frames, plus replies
// and keepalive. More than this in one go is a protocol violation.
const INBOX_CAPACITY = 260
// Frame sizes, from crates/host/src/subscribe.rs and crates/e2ee/src/frames.rs.
// MAX_EVENT_BYTES (1 << 20) is the length of the whole serialized push frame (`sized` measures
// `frame.to_string()`, envelope fields included): a larger event is sent as a small `truncated` frame.
const HOST_MAX_PLAINTEXT = 1 << 20
// Sealed frame = nonce 24 + tag 16 + (header 42 + plaintext) = plaintext + 82 bytes.
const SEAL_OVERHEAD = 24 + 16 + 42
// The largest frame the host can send: 1 MiB + 82 = 1_048_658 bytes. This is far below the e2ee wire
// ceiling (MAX_WIRE_FRAME 8 MiB binary, MAX_TEXT_FRAME 6 MiB text). Replies are smaller: a 64-entry
// session.list is about 100 KiB, a snapshot or head record under 1 KiB.
const MAX_FRAME_BYTES = HOST_MAX_PLAINTEXT + SEAL_OVERHEAD
// The host queues at most QUEUE_BYTES (8 MiB) of serialized frames per phone across its subscriptions
// (2 MiB each); add one more maximal frame for a reply or a frame already written, and the seal overhead
// of a full queue: 8 MiB + 1 MiB + 260 x 82 = 8_388_608 + 1_048_576 + 21_320 = 9_458_504 bytes of sealed frames.
const INBOX_BYTES = (8 << 20) + HOST_MAX_PLAINTEXT + INBOX_CAPACITY * SEAL_OVERHEAD

const authenticated = z.strictObject({ result: z.strictObject({ status: z.literal('authenticated') }) })
const hostInfo = z.object({
  versions: z.array(z.string()), features: z.array(z.string()),
  head: z.object({ counter: z.number().int().nonnegative(), digest: z.string().regex(/^[0-9a-f]{64}$/) }),
  head_record: z.string().optional(),
})
// The registry-pin envelope of `host.info` (PROTOCOL: since_counter, include_pinned, include_head). The
// records stay Base64 text here; registry-pin.ts decodes and checks them.
const hostInfoPage = z.object({
  head: z.object({ counter: z.number().int().nonnegative(), digest: z.string().regex(/^[0-9a-f]{64}$/) }),
  records: z.array(z.string()).optional(),
  pinned_record: z.string().nullable().optional(),
  head_record: z.string().optional(),
})
const sessionList = z.object({
  sessions: z.array(z.object({
    id: z.string(), title_or_folder: z.string().nullable(), cwd_display: z.string().nullable(),
    state: z.enum(['working', 'waiting_approval', 'idle', 'unknown']),
    last_activity_ms: z.number().int().nullable(), pending_approvals: z.number().int().nonnegative(),
  })),
  unavailable: z.boolean().optional(),
})
const subscribed = z.object({ subscribed: z.literal(true), epoch: z.string(), revision: z.number().int().nonnegative() })
const unsubscribed = z.object({ unsubscribed: z.literal(true) })
// `permission.respond` result: `resolved` or `already_resolved`; the refusals are host errors (`pending`: no result yet, retry the same request).
const responded = z.object({ status: z.string().max(32) })
// `session.prompt` result: `accepted` or `replayed`; refusals are host errors (`pending`: retry the same idem).
const prompted = z.object({ status: z.string().max(32) })

export type HostInfo = z.infer<typeof hostInfo>
export type HostInfoPage = z.infer<typeof hostInfoPage>
export type HostInfoPageParams = { since_counter?: number; include_pinned?: true; include_head?: true }
export type SessionList = z.infer<typeof sessionList>
export type Subscribed = z.infer<typeof subscribed>

export type Reconnected = {
  hostInfo(params?: { includeHead?: boolean }): Promise<HostInfo>
  /** `host.info` with the registry-pin parameters sent exactly as given. An `invalid` answer rejects as
   * `host_error` with detail `invalid`. */
  hostInfoPage(params: HostInfoPageParams): Promise<HostInfoPage>
  sessionList(): Promise<SessionList>
  subscribe(sessionId: string, since?: { epoch: string; revision: number }): Promise<Subscribed>
  unsubscribe(sessionId: string): Promise<void>
  /** The signed `permission.respond` (docs/PROTOCOL.md); a refusal rejects as `host_error` with the code in `detail`. */
  respond(params: object): Promise<{ status: string }>
  /** The signed `session.prompt` (docs/PROTOCOL.md); a refusal rejects as `host_error` with the code in `detail`. */
  prompt(params: object): Promise<{ status: string }>
  /** Local close: rejects a request in flight and does not call `onClose`. */
  close(): void
}

function classify(error: unknown): ReconnectError {
  if (error instanceof ReconnectError) return error
  if (error instanceof PairingError) {
    if (error.message === REFUSED) {
      const relayCode = error.relayCode
      if (relayCode === undefined) return new ReconnectError('relay_refused', REFUSED)
      if (relayCode === BAD_OUTER_CREDENTIAL) return new ReconnectError('relay_refused', REFUSED, String(relayCode))
      return new ReconnectError('host_offline', 'Relay refused the connection', String(relayCode))
    }
    if (error.message === HANDSHAKE_TIMEOUT || error.message === REPLY_TIMEOUT) return new ReconnectError('timeout', error.message)
    if (/closed|failed/.test(error.message)) return new ReconnectError('closed', 'Reconnect connection closed')
  }
  return new ReconnectError('protocol', 'Reconnect protocol violation')
}

/** Dial a paired phone's host again: relay resume credential, a fresh E2EE v2 handshake, the signed
 * connection proof, then request/reply with host pushes. Nothing survives the returned object. */
export async function connect(
  paired: Pick<PairedRecord, 'conn' | 'host'>, options: ReconnectOptions = {},
): Promise<Reconnected> {
  const { host, conn } = paired
  if (!host || !conn) throw new ReconnectError('repair_needed', 'This phone was paired before reconnect existed; pair it again')
  const token = await resumeTokenFor(conn)
  if (token === null) throw new ReconnectError('repair_needed', 'No reconnect credential is stored; pair this phone again')
  const spki = await keystore.publicKey(conn).catch(() => null)
  if (spki === null) throw new ReconnectError('repair_needed', 'The connection key is gone; pair this phone again')

  const deadline = Date.now() + (options.handshakeTimeoutMs ?? 20_000)
  const requestTimeout = options.requestTimeoutMs ?? 10_000
  let channel: Awaited<ReturnType<typeof openChannel>>
  try {
    channel = await openChannel({
      cellUrl: host.cellUrl, relayHostId: host.relayHostId, hostKeyB64: host.hostKeyB64,
      credential: token, credentialKind: 'resume', refusal: REFUSED, timeout: HANDSHAKE_TIMEOUT, deadline,
      createSocket: options.createSocket, signal: options.signal, capacity: INBOX_CAPACITY,
      maxQueuedBytes: INBOX_BYTES, maxFrame: MAX_FRAME_BYTES,
    })
  } catch (error) { throw classify(error) }
  const { wire, session, transmit, openJson, next } = channel
  const encoder = new TextEncoder()
  const seal = (value: unknown) => transmit(session.sealBinary(encoder.encode(JSON.stringify(value))))
  try {
    let proofDer: string
    try {
      const hash = decodeCanonicalBase64Bytes(session.transcriptHashB64)
      // A hung keystore call ends the connection at the handshake deadline.
      proofDer = encodeBase64Bytes(hexToBytes(await before(connectionProof(conn, hash!), deadline)))
    } catch (error) {
      throw error instanceof ReconnectError ? error : new ReconnectError('key_unavailable', 'The connection key could not sign')
    }
    seal({ proof: { spki_der: spki, proof_der: proofDer } })
    const reply = await openJson(await next())
    if (typeof reply === 'object' && reply !== null && 'error' in reply && reply.error === 'unauthorized') {
      throw new ReconnectError('proof_refused', 'Host refused the device proof')
    }
    if (!authenticated.safeParse(reply).success) throw new ReconnectError('protocol', 'Invalid authentication reply')
  } catch (error) {
    wire.close(classify(error))
    throw classify(error)
  }

  let ended: ReconnectError | undefined
  let inflight: { settle: (frame: unknown) => void; fail: (error: ReconnectError) => void } | undefined
  const idleProbe = options.idleProbeMs ?? 25_000
  const probeTimeout = options.probeTimeoutMs ?? 10_000
  // Cancel functions of `setTimer`: these deadlines also fire on native ticks, so they hold while locked.
  let idleTimer: (() => void) | undefined
  let probeTimer: (() => void) | undefined
  let pending = 0
  let tail: Promise<unknown> = Promise.resolve()
  const startProbeTimer = () => setTimer(() => end(new ReconnectError('timeout', REPLY_TIMEOUT)), probeTimeout)
  // Any received frame, keepalive included, proves the link: restart the idle clock. It never moves a
  // running probe's reply deadline, so a stream of pushes cannot hold the request queue open.
  function heard() {
    if (ended) return
    idleTimer?.()
    idleTimer = setTimer(onIdle, idleProbe)
  }
  function onIdle() {
    if (ended) return
    // A pending request has its own deadline; probe only a connection with nothing to do.
    if (pending > 0) return heard()
    pending++
    tail = tail.then(probe).finally(() => { pending-- })
  }
  // Queued like a request so replies stay in order; its reply is dropped, never given to a caller.
  async function probe() {
    if (ended) return
    await new Promise<void>(resolve => {
      probeTimer = startProbeTimer()
      const done = () => { probeTimer?.(); probeTimer = undefined; resolve() }
      inflight = { settle: done, fail: done }
      try { seal({ method: 'host.info' }) } catch (error) { end(classify(error)) }
    })
  }
  function end(reason: ReconnectError, notify = true) {
    if (ended) return
    ended = reason
    idleTimer?.()
    probeTimer?.()
    wire.close(new PairingError('Reconnect connection closed'))
    const waiting = inflight
    inflight = undefined
    waiting?.fail(reason)
    if (notify) try { options.onClose?.(reason) } catch { /* a callback failure must not hide the close */ }
  }
  // One reader for the whole connection: replies go to the request in flight, events to onPush.
  void (async () => {
    try {
      for (;;) {
        const frame = await openJson(await wire.next(undefined, REPLY_TIMEOUT), true)
        heard()
        if (typeof frame === 'object' && frame !== null && 'event' in frame) {
          if (typeof frame.event !== 'string') throw new ReconnectError('protocol', 'Invalid push frame')
          try { options.onPush?.(frame as PushFrame) } catch { /* a callback failure must not close the connection */ }
        } else if (inflight) {
          const waiting = inflight
          inflight = undefined
          waiting.settle(frame)
        } else throw new ReconnectError('protocol', 'Unexpected reply')
      }
    } catch (error) { end(classify(error)) }
  })()

  heard()
  function request<T>(method: string, params: object | undefined, schema: z.ZodType<T>): Promise<T> {
    // The deadline runs from the call, so time spent queued behind another request or a probe counts.
    const deadline = Date.now() + requestTimeout
    let sent = false
    const run = async (): Promise<T> => {
      if (ended) throw ended
      // Expired while queued: nothing was sent, so replies cannot fall out of step; reject only this request.
      if (Date.now() >= deadline) throw new ReconnectError('timeout', REPLY_TIMEOUT)
      sent = true
      const reply = await new Promise<unknown>((resolve, reject) => {
        // Once sent, a missed reply could desync the link: that timeout ends the connection.
        const cancel = setTimer(() => end(new ReconnectError('timeout', REPLY_TIMEOUT)), Math.max(0, deadline - Date.now()))
        inflight = {
          settle: frame => { cancel(); resolve(frame) },
          fail: error => { cancel(); reject(error) },
        }
        try { seal(params === undefined ? { method } : { method, params }) } catch (error) { end(classify(error)) }
      })
      if (typeof reply === 'object' && reply !== null && 'error' in reply && typeof reply.error === 'string') {
        throw new ReconnectError('host_error', 'Host refused the request', reply.error.slice(0, 32))
      }
      const parsed = z.strictObject({ result: schema }).safeParse(reply)
      if (!parsed.success) {
        const violation = new ReconnectError('protocol', 'Invalid reply')
        end(violation)
        throw violation
      }
      return parsed.data.result
    }
    pending++
    const ran = tail.then(run)
    // The queue advances only when this request has actually finished, however early its caller gave up.
    tail = ran.then(() => {}, () => {}).finally(() => { pending-- })
    return new Promise<T>((resolve, reject) => {
      const cancel = setTimer(() => { if (!sent) reject(new ReconnectError('timeout', REPLY_TIMEOUT)) }, requestTimeout)
      ran.then(value => { cancel(); resolve(value) }, error => { cancel(); reject(error) })
    })
  }

  return {
    hostInfo: ({ includeHead = false } = {}) =>
      request('host.info', includeHead ? { include_head: true } : undefined, hostInfo),
    hostInfoPage: params => request('host.info', params, hostInfoPage),
    sessionList: () => request('session.list', undefined, sessionList),
    subscribe: (sessionId, since) =>
      request('session.subscribe', since ? { session_id: sessionId, since } : { session_id: sessionId }, subscribed),
    unsubscribe: async sessionId => { await request('session.unsubscribe', { session_id: sessionId }, unsubscribed) },
    respond: params => request('permission.respond', params, responded),
    prompt: params => request('session.prompt', params, prompted),
    close: () => end(new ReconnectError('closed', 'Reconnect connection closed'), false),
  }
}
