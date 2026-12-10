import { bytesToHex } from '@noble/hashes/utils'
import { approvalDigest, type ApprovalContent } from '../phone-request'

// Pending approvals of one session, folded from `approval` / `approval_close` events (docs/PROTOCOL.md,
// "The pending-request event"). Pure and in memory. The phone shows exactly what the digest covers and
// recomputes the digest itself: a request it cannot verify, or finds odd, is never offered for approval.

/** The host's own caps: a request over them is not offered, so one that arrives anyway is refused. */
export const MAX_MESSAGE_BYTES = 8192
export const MAX_OPTION_BYTES = 256
export const MAX_OPTIONS = 16
const MAX_KEPT = 32

export type Approval = {
  requestId: string
  kind: 'tool' | 'ask_user'
  tool: string | null
  title: string
  message: string
  options: string[]
  /** Lowercase hex, as sent. */
  digest: string
  hostNonce: string
  /** Unix seconds. */
  expires: number
  /** Where the event was seen: the revision a `permission.respond` signs. */
  epoch: string
  revision: number
  /** The digest matches what is displayed and nothing in it is odd. Only then can it be approved. */
  verified: boolean
}

const HEX64 = /^[0-9a-f]{64}$/
// Control characters other than newline and tab (C0, DEL, C1) and Unicode format characters: soft hyphen,
// Arabic marks, ALM, Syriac and Mongolian separators, zero-width and bidi marks and overrides, invisible
// operators, BOM, interlinear annotations and the tag block.
const ODD = new RegExp(
  '[\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f\\u00ad\\u0600-\\u0605\\u061c\\u06dd\\u070f\\u180e'
  + '\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u206f\\ufeff\\ufff9-\\ufffb\\u{e0000}-\\u{e007f}]', 'u')
const utf8 = new TextEncoder()

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

function refused(c: ApprovalContent): boolean {
  const texts = [c.title, c.message, ...(c.tool ? [c.tool] : []), ...c.options]
  return texts.some(text => ODD.test(text))
    || utf8.encode(c.message).length > MAX_MESSAGE_BYTES
    || c.options.length > MAX_OPTIONS
    || c.options.some(option => utf8.encode(option).length > MAX_OPTION_BYTES)
}

/** An `approval` event payload as an approval, or null when it has no usable request id. Whatever else is
 * wrong with it leaves it kept but `verified: false`, so the sheet says so instead of silently hiding it. */
export function parseApproval(data: unknown, at: { epoch: string; revision: number }): Approval | null {
  if (!isRecord(data)) return null
  const requestId = data.request_id
  if (typeof requestId !== 'string' || requestId === '' || requestId.length > 128) return null
  const text = (value: unknown) => (typeof value === 'string' ? value : '')
  const kind = data.type === 'ask_user' ? 'ask_user' : 'tool'
  const optionList = Array.isArray(data.options) ? data.options : []
  const options = optionList.map(text)
  const shapeOk = (data.type === 'tool' || data.type === 'ask_user')
    && optionList.every(option => typeof option === 'string')
    && (data.tool === undefined || data.tool === null || typeof data.tool === 'string')
    && typeof data.title === 'string' && typeof data.message === 'string'
  const digest = text(data.digest)
  const hostNonce = text(data.host_nonce)
  const expires = typeof data.expires === 'number' && Number.isSafeInteger(data.expires) && data.expires > 0 ? data.expires : 0
  const item: Approval = {
    requestId, kind, tool: typeof data.tool === 'string' ? data.tool : null, title: text(data.title), message: text(data.message),
    options, digest, hostNonce, expires, epoch: at.epoch, revision: at.revision, verified: false,
  }
  if (!shapeOk || !HEX64.test(digest) || !HEX64.test(hostNonce) || expires === 0) return item
  const content: ApprovalContent = { requestId, kind, tool: item.tool, title: item.title, message: item.message, options }
  if (refused(content)) return item
  try { item.verified = bytesToHex(approvalDigest(content)) === digest } catch { /* a request that cannot be a request */ }
  return item
}

/** A repeated request id keeps the first event (its digest was the one displayed). */
export function addApproval(list: Approval[], item: Approval): Approval[] {
  if (list.some(a => a.requestId === item.requestId)) return list
  const next = [...list, item]
  return next.length > MAX_KEPT ? next.slice(next.length - MAX_KEPT) : next
}

/** `approval_close`: the request ended (answered at the Mac or elsewhere, cancelled, expired). */
export function closeApproval(list: Approval[], data: unknown): Approval[] {
  const id = isRecord(data) ? data.request_id : undefined
  if (typeof id !== 'string') return list
  const next = list.filter(a => a.requestId !== id)
  return next.length === list.length ? list : next
}

/** The requests still open at `nowMs` (Unix milliseconds): a request ends at its `expires` second. */
export function pending(list: readonly Approval[], nowMs: number): Approval[] {
  return list.filter(a => a.expires * 1000 > nowMs)
}

export const REQUEST_EXPIRED = 'This request expired'

/** What to tell the reader about a request they were shown that is no longer on screen unanswered: it
 * expired by the clock, or the Mac closed it (answered there or elsewhere, cancelled). Null while it is open. */
export function endedNote(item: Approval, stillListed: boolean, nowMs: number): string | null {
  if (item.expires * 1000 <= nowMs) return REQUEST_EXPIRED
  return stillListed ? null : 'This request is no longer open.'
}

/** The banner about a request that ended or was answered. It remembers which request ids were listed when
 * it was set; it is visible until a request with another id appears. The state is plain data with one
 * owner (the screen), and nothing clears it on a timer or an effect that could run after the child set it. */
export type ApprovalNote = { text: string; known: ReadonlySet<string> }

export const noteFor = (text: string, listed: readonly Approval[]): ApprovalNote =>
  ({ text, known: new Set(listed.map(a => a.requestId)) })

/** The note's text while no request it did not know of is listed, else null. */
export const visibleNote = (note: ApprovalNote | null, listed: readonly Approval[]): string | null =>
  note !== null && listed.every(a => note.known.has(a.requestId)) ? note.text : null

let debugCounter = 0

/** A fake `approval` event payload for the dev-only trigger, with a correct digest so the sheet treats it
 * as a real one. Whatever is answered goes to the host, which does not know the request. */
export function debugApprovalData(kind: 'tool' | 'ask_user', nowMs: number): Record<string, unknown> {
  const requestId = `debug-${nowMs}-${++debugCounter}`
  const body = kind === 'tool'
    ? { type: 'tool', tool: 'bash', title: 'Run command', message: `rm -rf build/\n${Array.from({ length: 30 }, (_, i) => `echo "line ${i + 1} of a long command"`).join('\n')}`, options: [] as string[] }
    : { type: 'ask_user', tool: null, title: 'Question', message: 'Which database should the migration target?', options: ['postgres', 'sqlite — local file', 'none of these'] }
  const digest = bytesToHex(approvalDigest({ requestId, kind, tool: body.tool, title: body.title, message: body.message, options: body.options }))
  return {
    request_id: requestId, type: body.type, ...(body.tool ? { tool: body.tool } : {}), title: body.title, message: body.message,
    ...(body.options.length > 0 ? { options: body.options } : {}), digest, host_nonce: '5c'.repeat(32),
    expires: Math.floor(nowMs / 1000) + 120,
  }
}
