import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { decodeCanonicalBase64Bytes, encodeBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { getRandomBytes } from 'expo-crypto'
import { decisionFits, decisionWire, respondMessage, type Decision } from './phone-request'
import { REQUEST_EXPIRED, type Approval } from './ui/approvals'

// Answering a pending request (docs/PROTOCOL.md, `permission.respond`): build the signed message from
// the event, sign it behind the per-use fingerprint/PIN prompt, send it, and turn every reply or failure
// into a short plain outcome. No React, no native module: everything native is injected.

/** The ten fields of `permission.respond` without the signature. */
export type RespondFields = {
  session_id: string; epoch: string; revision: number; request_id: string; host_nonce: string
  digest: string; decision: string; expires: number; idem: string
}
export type RespondParams = RespondFields & { sig: string }
/** `close`: the request is over for this phone (dismiss the sheet). `message`: a short line to show, or null. */
export type Outcome = { close: boolean; message: string | null }

/** 16 random bytes as hex: 32 printable characters (the protocol allows 16 to 64). */
export const newIdem = (): string => bytesToHex(getRandomBytes(16))

/** SHA-256 of the 32-byte host identity key the phone pinned at pairing (`host.hostKeyB64`). Throws on anything else. */
export function hostFingerprint(hostKeyB64: string): Uint8Array {
  const key = decodeCanonicalBase64Bytes(hostKeyB64)
  if (key === null || key.length !== 32) throw new RangeError('host key must be 32 bytes')
  return sha256(key)
}

/** The bytes to sign and the request fields, from the displayed event. Throws `BadDecision` for an answer the request does not allow. */
export function buildRespond(a: {
  item: Approval; sessionId: string; fingerprint: Uint8Array; decision: Decision; idem: string
}): { message: Uint8Array; unsigned: RespondFields } {
  const { item } = a
  decisionFits(a.decision, { requestId: item.requestId, kind: item.kind, tool: item.tool, title: item.title, message: item.message, options: item.options })
  const unsigned: RespondFields = {
    session_id: a.sessionId, epoch: item.epoch, revision: item.revision, request_id: item.requestId, host_nonce: item.hostNonce,
    digest: item.digest, decision: decisionWire(a.decision), expires: item.expires, idem: a.idem,
  }
  const message = respondMessage({
    hostFingerprint: a.fingerprint, sessionId: a.sessionId, epoch: item.epoch, revision: item.revision, requestId: item.requestId,
    hostNonce: hexToBytes(item.hostNonce), digest: hexToBytes(item.digest), decision: a.decision, expires: item.expires, idem: a.idem,
  })
  return { message, unsigned }
}

/** The wire form of the signature is canonical Base64 of the DER bytes. */
export const withSignature = <T extends object>(unsigned: T, derHex: string): T & { sig: string } =>
  ({ ...unsigned, sig: encodeBase64Bytes(hexToBytes(derHex)) })

const OVER: Outcome = { close: true, message: null }
const ANSWER_ON_MAC = 'Answer on the Mac.'
/** Shown instead of the Approve button for a request whose digest does not match. */
export const CANT_VERIFY = 'Can\'t verify this request — answer on the Mac.'

/** A reply `result` of `permission.respond`. */
export function replyOutcome(reply: unknown): Outcome {
  const status = typeof reply === 'object' && reply !== null && 'status' in reply ? reply.status : undefined
  if (status === 'resolved' || status === 'already_resolved') return { ...OVER }
  return { close: false, message: `The Mac gave an answer this phone does not know. ${ANSWER_ON_MAC}` }
}

/** A failed send: the host's own refusal is final; anything else is a transport problem. */
export function errorOutcome(error: unknown): Outcome {
  switch (hostRefusal(error)) {
    case 'conflict': return { close: true, message: 'Answered elsewhere' }
    case 'expired': return { close: true, message: REQUEST_EXPIRED }
    case 'invalid': return { close: true, message: `The Mac did not accept this answer. ${ANSWER_ON_MAC}` }
    case 'unauthorized': return { close: true, message: `This phone is not allowed to answer. ${ANSWER_ON_MAC}` }
    default: return { close: false, message: `The Mac refused the answer. ${ANSWER_ON_MAC}` }
  }
}

const UNREACHABLE: Outcome = { close: false, message: 'Could not reach your Mac. Tap again to retry.' }

/** The refusal code of a host error, null for a transport failure (closed, timeout, not connected). */
export function hostRefusal(error: unknown): string | null {
  if (typeof error !== 'object' || error === null || !('code' in error) || error.code !== 'host_error') return null
  return 'detail' in error && typeof error.detail === 'string' ? error.detail : 'unknown'
}

const SIGN_FAILURES: Record<string, string> = {
  cancelled: 'Cancelled. Nothing was sent.',
  auth_failed: 'Fingerprint not recognised. Try again, or use your PIN.',
  key_invalidated: 'This phone\'s approval key was reset. Pair it again, or answer on the Mac.',
  no_secure_lock: 'Set a screen lock on this phone to approve.',
  unavailable: 'The approval key is not available. Answer on the Mac.',
}

/** A `signApproval` failure (`ApprovalSignFailure.reason`); the sheet stays open. */
export function signFailureOutcome(error: unknown): Outcome {
  const reason = typeof error === 'object' && error !== null && 'reason' in error && typeof error.reason === 'string' ? error.reason : 'unavailable'
  return { close: false, message: SIGN_FAILURES[reason] ?? SIGN_FAILURES.unavailable }
}

/** Waits before each retry of a send that failed in transport (the connection was lost): up to three
 * retries, so four sends at most, always the same signed request. A retry is not made past the request's
 * own deadline. */
export const RETRY_DELAYS_MS = [1000, 2000, 4000] as const

/** Shown while the Mac has not yet confirmed an answer it received (`pending`). */
export const WAITING_FOR_MAC = 'Waiting for the Mac…'
/** Final, not success: the request ended and the Mac never confirmed the answer. */
export const NOT_CONFIRMED: Outcome = { close: true, message: 'Not confirmed — check the Mac' }

export type Prompt = { title: string; subtitle: string }
export type ResponderDeps = {
  /** The host fingerprint from the stored host key; defaults to `hostFingerprint`. */
  fingerprint?: (hostKeyB64: string) => Uint8Array
  /** The BiometricPrompt-gated approval signature as DER hex; rejects with `{reason}`. */
  sign: (alias: string, message: Uint8Array, prompt: Prompt) => Promise<string>
  /** `permission.respond` on the reconnect channel of `ctx.conn`; resolves the reply `result`. */
  send: (params: RespondParams, ctx: RespondContext) => Promise<unknown>
  newIdem?: () => string
  /** Unix milliseconds. */
  now?: () => number
  sleep: (ms: number) => Promise<void>
}
export type RespondContext = { conn?: string; sessionId: string; approveAlias?: string; hostKeyB64?: string }

/** What a sheet hears about the answers of one session of one Mac: `busy` (an answer started or ended) and
 * `outcome` (the result of one answer; `close` and `message` as in `Outcome`). */
export type ResponderEvent = { kind: 'busy' } | { kind: 'waiting'; requestId: string } | { kind: 'outcome'; requestId: string; outcome: Outcome }
export const scopeOf = (conn: string | undefined, sessionId: string) => `${conn ?? ''}\u0000${sessionId}`
const BACKLOG = 8

const promptFor = (d: Decision): Prompt => d.kind === 'deny'
  ? { title: 'Deny on your Mac?', subtitle: 'Deny this tool call' }
  : { title: 'Approve on your Mac?', subtitle: d.kind === 'answer' ? 'Answer a question' : 'Allow this tool call' }

export function createResponder(deps: ResponderDeps) {
  const now = deps.now ?? (() => Date.now())
  const idem = deps.newIdem ?? newIdem
  const fingerprintOf = deps.fingerprint ?? hostFingerprint
  // A signed request that was not answered stays usable (same idem, same signature) until its request ends.
  // It is keyed by everything the signature covers, so a changed revision, digest, epoch, session or Mac never reuses it.
  const signed = new Map<string, RespondParams>()
  const inflight = new Map<string, Promise<Outcome>>()
  const listeners = new Map<string, Set<(event: ResponderEvent) => void>>()
  const backlog = new Map<string, ResponderEvent[]>()
  const busyCount = new Map<string, number>()

  function emit(scope: string, event: ResponderEvent) {
    const heard = listeners.get(scope)
    if (heard && heard.size > 0) { for (const listener of [...heard]) listener(event); return }
    // No sheet is mounted (a reconnect): keep the outcome for the next one.
    if (event.kind === 'outcome') backlog.set(scope, [...(backlog.get(scope) ?? []), event].slice(-BACKLOG))
  }

  async function send(params: RespondParams, ctx: RespondContext, onWaiting: () => void): Promise<Outcome> {
    let lost = 0
    let waited = 0
    for (;;) {
      try { return replyOutcome(await deps.send(params, ctx)) } catch (error) {
        const refusal = hostRefusal(error)
        // `pending`: the Mac passed the answer on but has no result yet. It may already have taken effect, so
        // the same signed request goes again (backoff, capped) until the request itself ends.
        if (refusal === 'pending') {
          const delay = RETRY_DELAYS_MS[Math.min(waited++, RETRY_DELAYS_MS.length - 1)]
          if (now() + delay >= params.expires * 1000) return { ...NOT_CONFIRMED }
          onWaiting()
          await deps.sleep(delay)
          continue
        }
        if (refusal !== null) return errorOutcome(error)
        const delay = RETRY_DELAYS_MS[lost++]
        if (delay === undefined || now() + delay >= params.expires * 1000) return UNREACHABLE
        await deps.sleep(delay)
      }
    }
  }

  async function answer(ctx: RespondContext, item: Approval, decision: Decision, key: string, onWaiting: () => void): Promise<Outcome> {
    if (!item.verified) return { close: false, message: CANT_VERIFY }
    if (now() >= item.expires * 1000) return { close: true, message: REQUEST_EXPIRED }
    let params = signed.get(key)
    if (!params) {
      if (!ctx.approveAlias) return { close: false, message: 'This phone has no approval key. Pair it again.' }
      let fingerprint: Uint8Array
      try {
        if (!ctx.hostKeyB64) throw new RangeError('no host key')
        fingerprint = fingerprintOf(ctx.hostKeyB64)
      } catch { return { close: false, message: 'This phone cannot check which Mac this is. Pair it again.' } }
      let built: ReturnType<typeof buildRespond>
      try {
        built = buildRespond({ item, sessionId: ctx.sessionId, fingerprint, decision, idem: idem() })
      } catch (error) {
        const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined
        return code === 'BadDecision'
          ? { close: false, message: `This answer does not fit the request. ${ANSWER_ON_MAC}` }
          : { close: false, message: `This phone could not build the answer. ${ANSWER_ON_MAC}` }
      }
      let der: string
      try { der = await deps.sign(ctx.approveAlias, built.message, promptFor(decision)) } catch (error) { return signFailureOutcome(error) }
      params = withSignature(built.unsigned, der)
      signed.set(key, params)
      if (signed.size > 32) signed.delete(signed.keys().next().value as string)
    }
    const outcome = await send(params, ctx, onWaiting)
    if (outcome.close) signed.delete(key)
    return outcome
  }

  return {
    /** Sign (once per request and decision) and send one answer. The outcome is also published to the
     * scope's listeners, so the sheet that is mounted when it arrives hears it. A second call for the same
     * answer while one is in flight joins it. */
    respond(ctx: RespondContext, item: Approval, decision: Decision): Promise<Outcome> {
      const key = [ctx.conn ?? '', ctx.sessionId, item.epoch, item.revision, item.requestId, item.digest, decisionWire(decision)].join('\u0000')
      const joined = inflight.get(key)
      if (joined) return joined
      const scope = scopeOf(ctx.conn, ctx.sessionId)
      busyCount.set(scope, (busyCount.get(scope) ?? 0) + 1)
      emit(scope, { kind: 'busy' })
      const run = answer(ctx, item, decision, key, () => emit(scope, { kind: 'waiting', requestId: item.requestId })).then(outcome => outcome, () => UNREACHABLE).then(outcome => {
        inflight.delete(key)
        busyCount.set(scope, (busyCount.get(scope) ?? 1) - 1)
        emit(scope, { kind: 'busy' })
        emit(scope, { kind: 'outcome', requestId: item.requestId, outcome })
        return outcome
      })
      inflight.set(key, run)
      return run
    },
    /** Whether an answer for this session of this Mac is in flight. */
    busy: (scope: string): boolean => (busyCount.get(scope) ?? 0) > 0,
    /** Listen to one session of one Mac (`scopeOf`). Outcomes that arrived while nobody listened come first. */
    subscribe(scope: string, listener: (event: ResponderEvent) => void): () => void {
      const set = listeners.get(scope) ?? new Set()
      listeners.set(scope, set)
      set.add(listener)
      const late = backlog.get(scope) ?? []
      backlog.delete(scope)
      for (const event of late) listener(event)
      return () => { set.delete(listener) }
    },
  }
}

export type Responder = ReturnType<typeof createResponder>
