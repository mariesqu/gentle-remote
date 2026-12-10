import { hostFingerprint, hostRefusal, newIdem, RETRY_DELAYS_MS, signFailureOutcome, withSignature, NOT_CONFIRMED, type Prompt } from './approval-respond'
import { promptMessage } from './phone-request'

// Sending a typed reply (docs/PROTOCOL.md, `session.prompt`): check the text, sign it behind the per-use
// fingerprint/PIN prompt, send it, and turn every reply or failure into a short plain message. No React,
// no native module: everything native is injected.

/** The host refuses text over this many UTF-8 bytes. */
export const MAX_PROMPT_BYTES = 4000
/**
 * How long a signed prompt is valid. The host accepts up to its 60 s window plus 30 s of skew, and dates the
 * Gentle Shell action at `expires - 60`, which the feed refuses once it is 60 s old. The expiry is fixed before
 * the fingerprint prompt, so a 60 s lifetime made a reply that waited on the fingerprint arrive stale (seen on
 * the A22: accepted, then silently dropped by Gentle Shell). 85 s leaves room for the fingerprint and the skew.
 */
export const PROMPT_WINDOW_SECONDS = 85

const utf8 = new TextEncoder()

export type PromptCheck =
  | { ok: true; text: string; bytes: number }
  | { ok: false; reason: 'empty' | 'blank' | 'too_long' | 'control' | 'malformed'; bytes?: number }

/** The host's rules for `text`, applied before anything is signed. CRLF becomes LF (the text signed is the
 * text sent); a lone CR, any other control character (C0, DEL, C1) and an unpaired surrogate are refused. */
export function validatePrompt(raw: string): PromptCheck {
  const text = raw.replace(/\r\n/g, '\n')
  if (text === '') return { ok: false, reason: 'empty' }
  if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(text)) return { ok: false, reason: 'control' }
  if (/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(text)) return { ok: false, reason: 'malformed' }
  if (text.trim() === '') return { ok: false, reason: 'blank' }
  const bytes = utf8.encode(text).length
  return bytes > MAX_PROMPT_BYTES ? { ok: false, reason: 'too_long', bytes } : { ok: true, text, bytes }
}

const SUBTITLE_CHARS = 60
/** The first non-empty line of the text, shortened (at a whole character) for the biometric prompt only. */
export function promptSubtitle(text: string): string {
  const line = text.split('\n').map(l => l.trim()).find(l => l !== '') ?? ''
  const chars = Array.from(line)
  return chars.length <= SUBTITLE_CHARS ? line : `${chars.slice(0, SUBTITLE_CHARS - 1).join('')}…`
}

/** The six signed fields of `session.prompt`; the seventh, `sig`, is added by `PromptParams`. */
export type PromptFields = { session_id: string; epoch: string; revision: number; text: string; expires: number; idem: string }
export type PromptParams = PromptFields & { sig: string }

/** The bytes to sign and the request fields. */
export function buildPrompt(a: {
  fingerprint: Uint8Array; sessionId: string; epoch: string; revision: number; text: string; expires: number; idem: string
}): { message: Uint8Array; unsigned: PromptFields } {
  const unsigned: PromptFields = { session_id: a.sessionId, epoch: a.epoch, revision: a.revision, text: a.text, expires: a.expires, idem: a.idem }
  const message = promptMessage({
    hostFingerprint: a.fingerprint, sessionId: a.sessionId, epoch: a.epoch, revision: a.revision, text: a.text, expires: a.expires, idem: a.idem,
  })
  return { message, unsigned }
}

/** `sent`: the Mac wrote the reply to the session (clear the box). `message`: a short line to show. */
export type PromptOutcome = { sent: boolean; message: string }

export const SENT = 'Sent'
export const MAY_HAVE_LANDED = 'This may already have reached the Mac — send again?'
/** Signed requests (and unconfirmed texts) remembered at once. A few drafts per session are plenty; the
 * bound only keeps memory fixed, and a forgotten entry costs one more fingerprint, never a wrong send. */
const SIGNED_CACHE_MAX = 8
const UNREACHABLE: PromptOutcome = { sent: false, message: 'Could not reach your Mac. Tap Send to retry.' }

/** A reply `result` of `session.prompt`. */
export function promptReplyOutcome(reply: unknown): PromptOutcome {
  const status = typeof reply === 'object' && reply !== null && 'status' in reply ? reply.status : undefined
  if (status === 'accepted' || status === 'replayed') return { sent: true, message: SENT }
  return { sent: false, message: 'The Mac gave an answer this phone does not know. Check the Mac.' }
}

/** A failed send that the host answered: always final, nothing was written. */
export function promptErrorOutcome(error: unknown): PromptOutcome {
  switch (hostRefusal(error)) {
    case 'conflict': return { sent: false, message: 'The Mac is busy, try again when it\'s idle' }
    case 'expired': return { sent: false, message: 'That took too long. Check the phone\'s clock and try again.' }
    case 'invalid': return { sent: false, message: 'The Mac did not accept this reply. Check that the session is still running.' }
    case 'unauthorized': return { sent: false, message: 'This phone can\'t send replies; the Mac didn\'t turn on phone input' }
    default: return { sent: false, message: 'The Mac refused the reply.' }
  }
}

export type SenderDeps = {
  fingerprint?: (hostKeyB64: string) => Uint8Array
  /** The BiometricPrompt-gated approval signature as DER hex; rejects with `{reason}`. */
  sign: (alias: string, message: Uint8Array, prompt: Prompt) => Promise<string>
  /** `session.prompt` on the reconnect channel of `ctx.conn`; resolves the reply `result`. */
  send: (params: PromptParams, ctx: PromptContext) => Promise<unknown>
  newIdem?: () => string
  /** Unix milliseconds. */
  now?: () => number
  sleep: (ms: number) => Promise<void>
}
export type PromptContext = { conn?: string; sessionId: string; approveAlias?: string; hostKeyB64?: string }
/** The epoch and revision of the feed the user was looking at. */
export type PromptTarget = { epoch: string; revision: number }

export function createSender(deps: SenderDeps) {
  const now = deps.now ?? (() => Date.now())
  const idem = deps.newIdem ?? newIdem
  const fingerprintOf = deps.fingerprint ?? hostFingerprint
  // A signed request that was not answered stays usable (same idem, same signature) until its own expiry.
  // It is keyed by everything the signature covers, so other text, revision, epoch, session or Mac re-signs.
  const signed = new Map<string, PromptParams>()
  const inflight = new Map<string, Promise<PromptOutcome>>()
  // Text whose last send ended without the Mac's word (pending to the end, or the connection lost): the key of
  // that request. The reply may have landed, so a send that would need a new idem asks first.
  const unconfirmed = new Map<string, string>()

  /** `final`: the Mac gave its word on this request (the marker clears). `reusable`: the signed request may
   * be sent again as it is. `unknown`: an earlier attempt of this request ended without the Mac's word, so
   * it may have been written and nothing the Mac says now (not even `expired`, which it checks before the
   * idempotency table) proves it was not. */
  async function transmit(params: PromptParams, ctx: PromptContext, unknown: boolean): Promise<{ outcome: PromptOutcome; final: boolean; reusable: boolean }> {
    let lost = 0
    let waited = 0
    const notConfirmed = { outcome: { sent: false, message: NOT_CONFIRMED.message! }, final: false, reusable: false }
    for (;;) {
      // Retrying after the signed expiry (the phone slept through the backoff) would only earn `expired`.
      if (unknown && now() >= params.expires * 1000) return notConfirmed
      try { return { outcome: promptReplyOutcome(await deps.send(params, ctx)), final: true, reusable: false } } catch (error) {
        const refusal = hostRefusal(error)
        // `pending`: the write may still land, so the same signed request goes again until it expires.
        if (refusal === 'pending') {
          unknown = true
          const delay = RETRY_DELAYS_MS[Math.min(waited++, RETRY_DELAYS_MS.length - 1)]
          if (now() + delay >= params.expires * 1000) return { ...notConfirmed, reusable: true }
          await deps.sleep(delay)
          continue
        }
        if (refusal !== null) {
          if (!unknown) return { outcome: promptErrorOutcome(error), final: true, reusable: false }
          // A refusal on a retry settles nothing about the earlier attempt: keep the marker, drop the request.
          return refusal === 'expired' ? notConfirmed : { outcome: promptErrorOutcome(error), final: false, reusable: false }
        }
        unknown = true
        const delay = RETRY_DELAYS_MS[lost++]
        if (delay === undefined || now() + delay >= params.expires * 1000) return { outcome: UNREACHABLE, final: false, reusable: true }
        await deps.sleep(delay)
      }
    }
  }

  async function run(ctx: PromptContext, target: PromptTarget, text: string, key: string, textKey: string): Promise<PromptOutcome> {
    let params = signed.get(key)
    if (params && now() >= params.expires * 1000) { signed.delete(key); params = undefined }
    if (!params) {
      if (!ctx.approveAlias) return { sent: false, message: 'This phone has no approval key. Pair it again.' }
      let fingerprint: Uint8Array
      try {
        if (!ctx.hostKeyB64) throw new RangeError('no host key')
        fingerprint = fingerprintOf(ctx.hostKeyB64)
      } catch { return { sent: false, message: 'This phone cannot check which Mac this is. Pair it again.' } }
      let built: ReturnType<typeof buildPrompt>
      try {
        built = buildPrompt({
          fingerprint, sessionId: ctx.sessionId, epoch: target.epoch, revision: target.revision, text,
          expires: Math.floor(now() / 1000) + PROMPT_WINDOW_SECONDS, idem: idem(),
        })
      } catch { return { sent: false, message: 'This phone could not build the reply.' } }
      let der: string
      try { der = await deps.sign(ctx.approveAlias, built.message, { title: 'Send to your Mac?', subtitle: promptSubtitle(text) }) } catch (error) {
        return { sent: false, message: signFailureOutcome(error).message! }
      }
      params = withSignature(built.unsigned, der)
      signed.set(key, params)
      if (signed.size > SIGNED_CACHE_MAX) signed.delete(signed.keys().next().value as string)
    }
    const { outcome, final, reusable } = await transmit(params, ctx, unconfirmed.get(textKey) === key)
    // The Mac's word on a first attempt ends this request (a refusal wrote nothing and the next try signs anew;
    // success is done). Without it the marker stays, and the request only if it can still be sent as it is.
    if (final) { signed.delete(key); unconfirmed.delete(textKey) } else {
      if (!reusable) signed.delete(key)
      unconfirmed.delete(textKey) // keeps the insertion order fresh
      unconfirmed.set(textKey, key)
      if (unconfirmed.size > SIGNED_CACHE_MAX) unconfirmed.delete(unconfirmed.keys().next().value as string)
    }
    return outcome
  }

  return {
    /** Check, sign (once per text, revision and epoch) and send one reply. A second call for the same
     * message while one is in flight joins it. */
    send(ctx: PromptContext, target: PromptTarget, raw: string): Promise<PromptOutcome> {
      const check = validatePrompt(raw)
      if (!check.ok) return Promise.resolve({ sent: false, message: invalidMessage(check) })
      const key = [ctx.conn ?? '', ctx.sessionId, target.epoch, target.revision, check.text].join('\u0000')
      const joined = inflight.get(key)
      if (joined) return joined
      const textKey = [ctx.conn ?? '', ctx.sessionId, check.text].join('\u0000')
      const before = unconfirmed.get(textKey)
      if (before !== undefined) {
        // The old signed request is still the one to send (same idem, the Mac dedupes it) only while it is
        // unexpired; anything else would be a second delivery, so the first tap warns and the second goes.
        const old = signed.get(key)
        if (!(before === key && old !== undefined && now() < old.expires * 1000)) {
          unconfirmed.delete(textKey)
          return Promise.resolve({ sent: false, message: MAY_HAVE_LANDED })
        }
      }
      const started = run(ctx, target, check.text, key, textKey).catch((): PromptOutcome => UNREACHABLE).then(outcome => {
        inflight.delete(key)
        return outcome
      })
      inflight.set(key, started)
      return started
    },
  }
}

export type Sender = ReturnType<typeof createSender>

/** What to tell the user about text that cannot be sent. */
export function invalidMessage(check: Extract<PromptCheck, { ok: false }>): string {
  switch (check.reason) {
    case 'empty': return 'Type a reply first.'
    case 'blank': return 'A reply cannot be only spaces.'
    case 'too_long': return `Too long: ${check.bytes} of ${MAX_PROMPT_BYTES} bytes.`
    case 'control': return 'The reply has a control character the Mac does not accept.'
    case 'malformed': return 'The reply has a character that cannot be sent.'
  }
}
