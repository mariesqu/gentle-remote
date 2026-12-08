import { parsePairingCode } from '@orca-mobile/src/pairing/pairing'
import { relayConnectWebSocketUrl } from '@orca-mobile/src/transport/relay/mobile-relay-connect-url'
import { MobileE2EEV2ClientSession } from '@orca-mobile/src/transport/encryption/mobile-e2ee-v2-client-session'
import { websocketPayloadToUint8 } from '@orca-mobile/src/transport/encryption/websocket-payload-bytes'
import { RelayPhoneHelloSchema } from '@orca-shared/remote-runtime/relay/mobile-relay-phone-protocol'
import { z } from 'zod'

const MAX_FRAME = 256 * 1024 // host pair_wire::MAX_REQUEST includes the sealed frame overhead
const admitted = z.strictObject({ result: z.strictObject({ status: z.literal('admitted') }) })
class PairingError extends Error {}

const GENTLE_SCHEME = /^gentle-remote:\/\//i

/** ADR-0023: Gentle's branded wrapper over Orca's v2 offer. Rewrite only the scheme so
 * Orca's own URL validation still applies to everything after it. Other input is untouched. */
function toOrcaScheme(input: string): string {
  const trimmed = input.trim()
  return GENTLE_SCHEME.test(trimmed) ? `orca://${trimmed.slice('gentle-remote://'.length)}` : input
}

type PairingSocket = Pick<WebSocket, 'binaryType' | 'readyState' | 'send' | 'close' |
  'onopen' | 'onmessage' | 'onclose' | 'onerror'>
type Options = {
  createSocket?: (url: string) => PairingSocket
  handshakeTimeoutMs?: number
  replyTimeoutMs?: number
  /** Registration only: bound for the host's local-consent activation result. */
  confirmTimeoutMs?: number
}

export type PairingSession = {
  /** Standard padded base64, as returned by Orca. */
  readonly transcriptHash: string
  /** One request at a time: call receive before sending the next request. */
  send(value: unknown): void
  receive(timeoutMs?: number): Promise<unknown>
  close(): void
}

// One frame of lookahead keeps back-to-back events ordered without an unbounded queue.
function socketInbox(socket: PairingSocket) {
  const opened = Symbol('opened')
  let closed: PairingError | undefined
  let orderly = false
  let queued: { data: unknown; arrivedAt: number } | undefined
  let waiter: { timer: ReturnType<typeof setTimeout>; deadline: number; timeout: string; resolve: (data: unknown) => void; reject: (error: Error) => void } | undefined
  function close(error = new PairingError('Pairing connection closed'), drain = false) {
    if (closed) {
      if (orderly && !drain) { orderly = false; closed = error; queued = undefined }
      return
    }
    closed = error
    orderly = drain
    if (!orderly) queued = undefined
    if (waiter) {
      clearTimeout(waiter.timer)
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
      if (arrivedAt > waiter.deadline) return close(new PairingError(waiter.timeout))
      clearTimeout(waiter.timer)
      const { resolve } = waiter
      waiter = undefined
      resolve(data)
    } else if (!queued) queued = { data, arrivedAt }
    else close(new PairingError('Unexpected pairing frame'))
  }
  socket.onopen = () => push(opened)
  socket.onmessage = event => push(event.data)
  // Android's WebSocket event omits wasClean; use the normal closure code.
  socket.onclose = event => close(undefined, event.code === 1000)
  socket.onerror = () => close(new PairingError('Pairing connection failed'))
  return {
    opened, close,
    check(allowDrain = false) { if (closed && !(allowDrain && orderly)) throw closed },
    async next(deadline: number, timeout: string) {
      if (queued) {
        const { data, arrivedAt } = queued
        queued = undefined
        if (arrivedAt > deadline) throw new PairingError(timeout)
        return data
      }
      if (closed) throw closed
      const delay = deadline - Date.now()
      if (delay <= 0) throw new PairingError(timeout)
      return new Promise<unknown>((resolve, reject) => {
        waiter = { resolve, reject, deadline, timeout, timer: setTimeout(() => close(new PairingError(timeout)), delay) }
      })
    },
  }
}

function parseJson(value: unknown, message: string): unknown {
  if (typeof value === 'string' && value.length <= MAX_FRAME) {
    try { return JSON.parse(value) } catch { /* only report the stage */ }
  }
  throw new PairingError(message)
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
    const url = relayConnectWebSocketUrl(cellUrl, relayHostId)
    const socket = options.createSocket ? options.createSocket(url) : new WebSocket(url)
    const wire = inbox = socketInbox(socket)
    socket.binaryType = 'arraybuffer'
    const nextHandshakeFrame = () => wire.next(deadline, 'Pairing handshake timed out')
    const session = MobileE2EEV2ClientSession.create({
      desktopPublicKeyB64: offer.publicKeyB64, transport: 'relay', relayHostId,
    })
    function transmit(frame: string | Uint8Array<ArrayBuffer>) {
      wire.check()
      if (socket.readyState !== 1) throw new PairingError('Pairing connection closed')
      if (frame.length > MAX_FRAME) throw new PairingError('Pairing frame too large')
      socket.send(frame)
    }
    const encoder = new TextEncoder()
    async function openJson(raw: unknown, delivered = false) {
      // We asked for ArrayBuffer; don't accept text or unbounded async Blob conversion.
      const bytes = raw instanceof ArrayBuffer || raw instanceof Uint8Array
        ? await websocketPayloadToUint8(raw) : null
      // A frame already handed to a waiting receive stays valid even if a non-1000 close follows it.
      if (!delivered) wire.check(true)
      const plaintext = bytes && bytes.length <= MAX_FRAME ? session.openBinary(bytes) : null
      if (!plaintext) throw new PairingError('Invalid encrypted pairing frame')
      return parseJson(new TextDecoder('utf-8', { fatal: true }).decode(plaintext), 'Invalid pairing JSON')
    }

    if (await nextHandshakeFrame() !== wire.opened) throw new PairingError('Expected pairing socket open')
    transmit(JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential: inviteToken }))
    const hello = RelayPhoneHelloSchema.safeParse(parseJson(await nextHandshakeFrame(), 'Invalid relay hello'))
    if (!hello.success) throw new PairingError('Invalid relay hello')
    if (!hello.data.ok || hello.data.credentialKind !== 'invite') {
      throw new PairingError('Relay did not accept the pairing invite')
    }
    transmit(JSON.stringify(session.hello))
    if (!session.acceptReady(parseJson(await nextHandshakeFrame(), 'Invalid E2EE v2 ready'))) {
      throw new PairingError('Invalid E2EE v2 ready')
    }
    // Gentle's provisional envelope is not Orca's text e2ee_auth protocol.
    transmit(session.sealBinary(encoder.encode(offer.deviceToken)))
    if (!admitted.safeParse(await openJson(await nextHandshakeFrame())).success) {
      throw new PairingError('Host refused pairing admission')
    }
    wire.check()

    let replyDeadline: number | undefined
    let receiving = false
    return {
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
