import { parsePairingCode } from '@orca-mobile/src/pairing/pairing'
import { relayConnectWebSocketUrl } from '@orca-mobile/src/transport/relay/mobile-relay-connect-url'
import { MobileE2EEV2ClientSession } from '@orca-mobile/src/transport/encryption/mobile-e2ee-v2-client-session'
import { websocketPayloadToUint8 } from '@orca-mobile/src/transport/encryption/websocket-payload-bytes'
import { RelayPhoneHelloSchema } from '@orca-shared/remote-runtime/relay/mobile-relay-phone-protocol'
import { z } from 'zod'
import { setTimer } from './native-timers'

export const MAX_FRAME = 256 * 1024 // host pair_wire::MAX_REQUEST includes the sealed frame overhead
const admitted = z.strictObject({ result: z.strictObject({ status: z.literal('admitted') }) })
export class PairingError extends Error {
  /** A relay hello with `ok:false`: the relay's own close code (4000-4999). */
  readonly relayCode?: number
  constructor(message: string, relayCode?: number) {
    super(message)
    this.relayCode = relayCode
  }
}

const GENTLE_SCHEME = /^gentle-remote:\/\//i

/** ADR-0023: Gentle's branded wrapper over Orca's v2 offer. Rewrite only the scheme so
 * Orca's own URL validation still applies to everything after it. Other input is untouched. */
function toOrcaScheme(input: string): string {
  const trimmed = input.trim()
  return GENTLE_SCHEME.test(trimmed) ? `orca://${trimmed.slice('gentle-remote://'.length)}` : input
}

type PairingSocket = Pick<WebSocket, 'binaryType' | 'readyState' | 'send' | 'close' |
  'onopen' | 'onmessage' | 'onclose' | 'onerror'>
export type Options = {
  createSocket?: (url: string) => PairingSocket
  handshakeTimeoutMs?: number
  replyTimeoutMs?: number
  /** Registration only: bound for the host's local-consent activation result. */
  confirmTimeoutMs?: number
}

export type PairingSession = {
  /** What a later reconnect dials: everything but the single-use invite. */
  readonly host: { cellUrl: string; directorUrl: string; relayHostId: string; hostKeyB64: string }
  /** Standard padded base64, as returned by Orca. */
  readonly transcriptHash: string
  /** One request at a time: call receive before sending the next request. */
  send(value: unknown): void
  receive(timeoutMs?: number): Promise<unknown>
  close(): void
}

// A bounded queue keeps back-to-back events ordered while the reader works. Pairing keeps one frame
// of lookahead; a connection that may be sent bursts passes its worst case. Past `capacity` frames or
// `maxBytes` queued bytes it closes.
const sizeOf = (data: unknown) => typeof data === 'string' ? data.length
  : data instanceof ArrayBuffer || ArrayBuffer.isView(data) ? data.byteLength : 0

export function socketInbox(socket: PairingSocket, capacity = 1, maxBytes = Infinity) {
  const opened = Symbol('opened')
  let closed: PairingError | undefined
  let orderly = false
  const queued: { data: unknown; arrivedAt: number; size: number }[] = []
  let queuedBytes = 0
  let waiter: { timer: (() => void) | undefined; deadline: number | undefined; timeout: string; resolve: (data: unknown) => void; reject: (error: Error) => void } | undefined
  function close(error = new PairingError('Pairing connection closed'), drain = false) {
    if (closed) {
      if (orderly && !drain) { orderly = false; closed = error; queued.length = 0; queuedBytes = 0 }
      return
    }
    closed = error
    orderly = drain
    if (!orderly) { queued.length = 0; queuedBytes = 0 }
    if (waiter) {
      waiter.timer?.()
      waiter.reject(error)
      waiter = undefined
    }
    socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null
    try { socket.close() } catch { /* terminal; do not disclose socket internals */ }
  }
  function push(data: unknown) {
    if (closed) return
    const arrivedAt = Date.now()
    if (waiter) {
      if (waiter.deadline !== undefined && arrivedAt > waiter.deadline) return close(new PairingError(waiter.timeout))
      waiter.timer?.()
      const { resolve } = waiter
      waiter = undefined
      resolve(data)
    } else if (queued.length < capacity && queuedBytes + sizeOf(data) <= maxBytes) {
      const size = sizeOf(data)
      queued.push({ data, arrivedAt, size })
      queuedBytes += size
    } else close(new PairingError('Unexpected pairing frame'))
  }
  socket.onopen = () => push(opened)
  socket.onmessage = event => push(event.data)
  // Android's WebSocket event omits wasClean; use the normal closure code.
  socket.onclose = event => close(undefined, event.code === 1000)
  socket.onerror = () => close(new PairingError('Pairing connection failed'))
  return {
    opened, close,
    check(allowDrain = false) { if (closed && !(allowDrain && orderly)) throw closed },
    /** The next frame. Without a `deadline` the wait never expires and queued frames are never stale. */
    async next(deadline: number | undefined, timeout: string) {
      const first = queued.shift()
      if (first) {
        queuedBytes -= first.size
        if (deadline !== undefined && first.arrivedAt > deadline) throw new PairingError(timeout)
        return first.data
      }
      if (closed) throw closed
      const delay = deadline === undefined ? undefined : deadline - Date.now()
      if (delay !== undefined && delay <= 0) throw new PairingError(timeout)
      return new Promise<unknown>((resolve, reject) => {
        waiter = {
          resolve, reject, deadline, timeout,
          timer: delay === undefined ? undefined : setTimer(() => close(new PairingError(timeout)), delay),
        }
      })
    },
  }
}

function parseJson(value: unknown, message: string, limit = MAX_FRAME): unknown {
  if (typeof value === 'string' && value.length <= limit) {
    try { return JSON.parse(value) } catch { /* only report the stage */ }
  }
  throw new PairingError(message)
}

export type ChannelParams = {
  cellUrl: string; relayHostId: string; hostKeyB64: string
  /** The relay connect credential: a pairing invite or a resume token. */
  credential: string; credentialKind: 'invite' | 'resume'
  /** Messages for a relay that refuses the credential or kind, and for a handshake past `deadline`. */
  refusal: string; timeout: string; deadline: number
  createSocket?: Options['createSocket']
  /** Frames the inbox may hold while the reader is busy (default 1). */
  capacity?: number
  /** Total bytes the inbox may hold while the reader is busy (default unbounded: pairing holds one frame). */
  maxQueuedBytes?: number
  /** Largest sealed frame and plaintext accepted from the host (default `MAX_FRAME`, pairing's). */
  maxFrame?: number
  /** Aborting closes the socket and fails whatever is waiting on it, during the handshake or after. */
  signal?: AbortSignal
}

/** Dial the relay, authenticate with the credential and finish the Orca E2EE v2 initiator handshake
 * to the host key. Returns the sealed channel; on any failure the socket is closed and a PairingError thrown. */
export async function openChannel(params: ChannelParams) {
  let wire: ReturnType<typeof socketInbox> | undefined
  try {
    if (params.signal?.aborted) throw new PairingError('Pairing connection closed')
    const url = relayConnectWebSocketUrl(params.cellUrl, params.relayHostId)
    const socket = params.createSocket ? params.createSocket(url) : new WebSocket(url)
    const inbox = wire = socketInbox(socket, params.capacity, params.maxQueuedBytes)
    params.signal?.addEventListener('abort', () => inbox.close(new PairingError('Pairing connection closed')), { once: true })
    const limit = params.maxFrame ?? MAX_FRAME
    socket.binaryType = 'arraybuffer'
    const next = () => inbox.next(params.deadline, params.timeout)
    const session = MobileE2EEV2ClientSession.create({
      desktopPublicKeyB64: params.hostKeyB64, transport: 'relay', relayHostId: params.relayHostId,
    })
    function transmit(frame: string | Uint8Array<ArrayBuffer>) {
      inbox.check()
      if (socket.readyState !== 1) throw new PairingError('Pairing connection closed')
      if (frame.length > MAX_FRAME) throw new PairingError('Pairing frame too large')
      socket.send(frame)
    }
    async function openJson(raw: unknown, delivered = false) {
      // We asked for ArrayBuffer; don't accept text or unbounded async Blob conversion.
      const bytes = raw instanceof ArrayBuffer || raw instanceof Uint8Array
        ? await websocketPayloadToUint8(raw) : null
      // A frame already handed to a waiting receive stays valid even if a non-1000 close follows it.
      if (!delivered) inbox.check(true)
      const plaintext = bytes && bytes.length <= limit ? session.openBinary(bytes) : null
      if (!plaintext) throw new PairingError('Invalid encrypted pairing frame')
      return parseJson(new TextDecoder('utf-8', { fatal: true }).decode(plaintext), 'Invalid pairing JSON', limit)
    }

    if (await next() !== inbox.opened) throw new PairingError('Expected pairing socket open')
    transmit(JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential: params.credential }))
    const hello = RelayPhoneHelloSchema.safeParse(parseJson(await next(), 'Invalid relay hello'))
    if (!hello.success) throw new PairingError('Invalid relay hello')
    if (!hello.data.ok) throw new PairingError(params.refusal, hello.data.code)
    if (hello.data.credentialKind !== params.credentialKind) throw new PairingError(params.refusal)
    transmit(JSON.stringify(session.hello))
    if (!session.acceptReady(parseJson(await next(), 'Invalid E2EE v2 ready'))) {
      throw new PairingError('Invalid E2EE v2 ready')
    }
    return { wire: inbox, session, transmit, openJson, next }
  } catch (error) {
    const failure = error instanceof PairingError ? error : new PairingError('Could not establish secure pairing')
    wire?.close(failure)
    throw failure
  }
}

export async function connectPairing(input: string, options: Options = {}): Promise<PairingSession> {
  // Orca's parser uses the pinned v2 schema (including the live relay expiry check).
  const offer = parsePairingCode(toOrcaScheme(input))
  if (offer?.scope !== 'mobile' || !offer.relay) {
    throw new PairingError('Invalid or expired mobile relay pairing code')
  }
  const { cellUrl, relayHostId, inviteToken, inviteExpiresAt } = offer.relay
  const deadline = Math.min(inviteExpiresAt, Date.now() + (options.handshakeTimeoutMs ?? 20_000))
  const replyTimeout = options.replyTimeoutMs ?? 10_000
  let inbox: ReturnType<typeof socketInbox> | undefined
  try {
    const { wire, session, transmit, openJson, next } = await openChannel({
      cellUrl, relayHostId, hostKeyB64: offer.publicKeyB64, credential: inviteToken, credentialKind: 'invite',
      refusal: 'Relay did not accept the pairing invite', timeout: 'Pairing handshake timed out', deadline,
      createSocket: options.createSocket,
    })
    inbox = wire
    const encoder = new TextEncoder()
    // Gentle's provisional envelope is not Orca's text e2ee_auth protocol.
    transmit(session.sealBinary(encoder.encode(offer.deviceToken)))
    if (!admitted.safeParse(await openJson(await next())).success) {
      throw new PairingError('Host refused pairing admission')
    }
    wire.check()

    let replyDeadline: number | undefined
    let receiving = false
    return {
      host: { cellUrl, directorUrl: offer.relay.directorUrl, relayHostId, hostKeyB64: offer.publicKeyB64 },
      transcriptHash: session.transcriptHashB64,
      send(value) {
        wire.check()
        if (replyDeadline !== undefined) throw new PairingError('Pairing reply already pending')
        try {
          const json = JSON.stringify(value)
          if (json === undefined) throw new PairingError('Invalid pairing JSON')
          if (Date.now() >= inviteExpiresAt) throw new PairingError('Pairing invite expired')
          replyDeadline = Math.min(inviteExpiresAt, Date.now() + replyTimeout)
          transmit(session.sealBinary(encoder.encode(json)))
        } catch (error) {
          const failure = error instanceof PairingError ? error : new PairingError('Could not send pairing request')
          wire.close(failure)
          throw failure
        }
      },
      async receive(timeoutMs?: number) {
        // With an explicit bound and no request in flight, wait for one unsolicited host frame.
        // The invite is spent at admission, so its expiry no longer bounds this wait.
        const unsolicited = replyDeadline === undefined && timeoutMs !== undefined && !receiving
        if ((replyDeadline === undefined && !unsolicited) || receiving) {
          wire.check()
          throw new PairingError('No pairing reply available')
        }
        const deadline = unsolicited ? Date.now() + timeoutMs! : replyDeadline!
        receiving = true
        try {
          return await openJson(await wire.next(deadline, unsolicited ? 'Pairing confirmation timed out' : 'Pairing reply timed out'), unsolicited)
        } catch (error) {
          const failure = error instanceof PairingError ? error : new PairingError('Could not read pairing reply')
          wire.close(failure)
          throw failure
        } finally {
          replyDeadline = undefined
          receiving = false
        }
      },
      close: () => wire.close(),
    }
  } catch (error) {
    const failure = error instanceof PairingError ? error : new PairingError('Could not establish secure pairing')
    inbox?.close(failure)
    throw failure
  }
}
