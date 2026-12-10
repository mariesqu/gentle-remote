import type { PushFrame } from '../reconnect'
import { addApproval, closeApproval, parseApproval, type Approval } from './approvals'

// The read-only live view, folded from the host's pushed frames (docs/PROTOCOL.md, session.subscribe).
// Pure and in memory only: nothing here is stored, and a connection reset drops every line. The bridge
// is the redaction point; this only shows what its explicit `{kind, data}` events carry, and a kind it
// does not know becomes a quiet note.

export const MAX_LINES = 300
/** The text kept is at most this many UTF-8 bytes. */
export const MAX_BYTES = 256 * 1024
const MAX_TEXT = 2000

export type Line =
  | { id: number; kind: 'user' | 'assistant' | 'message' | 'note'; text: string }
  | { id: number; kind: 'tool'; toolCallId: string; name: string; args: string; status: 'running' | 'done' | 'error' }
type NewLine = Line extends infer L ? (L extends Line ? Omit<L, 'id'> : never) : never

export type FeedStatus = 'waiting' | 'live' | 'reconnecting' | 'ended'
export type FeedState = {
  status: FeedStatus
  epoch: string | null
  revision: number | null
  working: boolean | null
  questionOpen: boolean
  /** The title of the question open at the Mac, if any. */
  prompt: string | null
  /** Requests the Mac offers for a remote answer (see approvals.ts); a resync seeds those its snapshot carries, a reset leaves none. */
  approvals: Approval[]
  lines: Line[]
  /** Ids only rise (a resync keeps counting), so the follow counters stay valid. */
  nextId: number
  bytes: number
  /** Older lines were dropped to stay within the caps. */
  dropped: boolean
  /** A gap or another epoch was seen: wait for the host's resync, apply nothing meanwhile. */
  needsResync: boolean
  notice: string | null
}

export const emptyFeed: FeedState = {
  status: 'waiting', epoch: null, revision: null, working: null, questionOpen: false, prompt: null, approvals: [],
  lines: [], nextId: 0, bytes: 0, dropped: false, needsResync: false, notice: null,
}

/** The UTF-8 length of a string, counted by hand (a lone surrogate counts 3, as its replacement character does). */
export function utf8Length(text: string): number {
  let bytes = 0
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c < 0x80) bytes += 1
    else if (c < 0x800) bytes += 2
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { bytes += 4; i++ }
    else bytes += 3
  }
  return bytes
}

const sizeOf = (line: Line) =>
  line.kind === 'tool' ? utf8Length(line.name) + utf8Length(line.args) + utf8Length(line.toolCallId) : utf8Length(line.text)

function clean(value: unknown, max = MAX_TEXT): string {
  return typeof value === 'string' ? value.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ' ').slice(0, max) : ''
}

function append(s: FeedState, line: NewLine): FeedState {
  const lines: Line[] = [...s.lines, { ...line, id: s.nextId } as Line]
  let bytes = s.bytes + sizeOf(lines[lines.length - 1])
  let dropped = s.dropped
  while (lines.length > 1 && (lines.length > MAX_LINES || bytes > MAX_BYTES)) {
    bytes -= sizeOf(lines.shift() as Line)
    dropped = true
  }
  return { ...s, lines, bytes, dropped, nextId: s.nextId + 1 }
}

const isRevision = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

/** The most approvals a snapshot seeds: the host's own cap on open requests. */
const MAX_SEEDED = 16

/** The approvals still open when the snapshot was taken (`[{revision, data}]`), through the same parse and
 * digest check as a live `approval` event, each at the revision it was emitted at. Anything else is skipped. */
function seedApprovals(snapshot: Record<string, unknown>, epoch: string): Approval[] {
  const offered = Array.isArray(snapshot.approvals) ? snapshot.approvals : []
  let approvals: Approval[] = []
  // Malformed entries are skipped before the cap, so junk never takes a valid request's place.
  for (const offer of offered) {
    if (approvals.length >= MAX_SEEDED) break
    if (!isRecord(offer) || !isRevision(offer.revision)) continue
    const item = parseApproval(offer.data, { epoch, revision: offer.revision })
    if (item !== null) approvals = addApproval(approvals, item)
  }
  return approvals
}

function resync(s: FeedState, frame: PushFrame): FeedState {
  const { epoch, revision, snapshot } = frame
  if (typeof epoch !== 'string' || epoch === '' || !isRevision(revision)) return s
  const flags = isRecord(snapshot) ? snapshot : {}
  const notice = s.status === 'reconnecting' ? 'Reconnected. Lines from before are not kept on this phone.'
    : s.epoch === null ? null
    : s.epoch !== epoch ? 'The session restarted on your Mac, so earlier lines were cleared.'
    : 'Some lines were missed, so the view was reloaded.'
  return {
    ...emptyFeed, nextId: s.nextId, status: 'live', epoch, revision, notice,
    working: typeof flags.working === 'boolean' ? flags.working : null,
    questionOpen: flags.question_open === true,
    approvals: seedApprovals(flags, epoch),
  }
}

function applyEvent(s: FeedState, kind: string, d: Record<string, unknown>): FeedState {
  switch (kind) {
    case 'message': {
      const text = clean(d.text)
      if (d.phase !== 'end' || text === '') return s
      return append(s, { kind: d.role === 'user' ? 'user' : d.role === 'assistant' ? 'assistant' : 'message', text })
    }
    case 'tool_execution': {
      const toolCallId = clean(d.toolCallId, 128)
      const name = clean(d.toolName, 100) || 'tool'
      if (d.phase === 'start') return append(s, { kind: 'tool', toolCallId, name, args: clean(d.args, 500), status: 'running' })
      if (d.phase !== 'end') return s
      const status = d.isError === true ? 'error' : 'done'
      const at = toolCallId === '' ? -1 : s.lines.findIndex(l => l.kind === 'tool' && l.toolCallId === toolCallId)
      if (at < 0) return append(s, { kind: 'tool', toolCallId, name, args: '', status })
      const lines = s.lines.slice()
      lines[at] = { ...(lines[at] as Extract<Line, { kind: 'tool' }>), status }
      return { ...s, lines }
    }
    case 'agent':
      if (d.state === 'start') return { ...s, working: true }
      if (d.state === 'settled') return { ...s, working: false, questionOpen: false, prompt: null }
      return s
    case 'ui_prompt':
      if (d.phase === 'start') return { ...s, questionOpen: true, prompt: clean(d.title, 200) || 'A question is open' }
      if (d.phase === 'end') return { ...s, questionOpen: false, prompt: null }
      return s
    case 'approval': return withApproval(s, d)
    case 'approval_close': return { ...s, approvals: closeApproval(s.approvals, d) }
    case 'session':
      return d.phase === 'compact' ? append(s, { kind: 'note', text: 'The session was compacted.' })
        : d.phase === 'compact_failed' ? append(s, { kind: 'note', text: 'Compaction failed.' })
        : d.phase === 'tree' ? append(s, { kind: 'note', text: 'The session tree changed.' })
        : s
    default:
      return append(s, { kind: 'note', text: /^[a-z_]{1,32}$/.test(kind) ? `Event: ${kind}` : 'Event' })
  }
}

/** Add an `approval` event payload seen at the feed's current epoch and revision. */
export function withApproval(s: FeedState, data: unknown): FeedState {
  if (s.epoch === null || s.revision === null) return s
  const item = parseApproval(data, { epoch: s.epoch, revision: s.revision })
  if (item === null) return s
  const approvals = addApproval(s.approvals, item)
  return approvals === s.approvals ? s : { ...s, approvals }
}

function event(s: FeedState, frame: PushFrame): FeedState {
  const { epoch, revision, payload } = frame
  if (s.status !== 'live' || s.epoch === null || s.revision === null || s.needsResync) return s
  if (typeof epoch !== 'string' || !isRevision(revision)) return s
  if (epoch !== s.epoch || revision > s.revision + 1) return { ...s, needsResync: true, notice: 'Catching up with the Mac…' }
  if (revision <= s.revision) return s
  if (payload === null && frame.truncated === true) {
    return append({ ...s, revision }, { kind: 'note', text: 'Content too large to show.' })
  }
  if (!isRecord(payload) || typeof payload.kind !== 'string') return s
  return applyEvent({ ...s, revision }, payload.kind, isRecord(payload.data) ? payload.data : {})
}

export function applyFrame(s: FeedState, frame: PushFrame): FeedState {
  switch (frame.event) {
    case 'session.resync': return resync(s, frame)
    case 'session.event': return event(s, frame)
    // The host may end a session without an approval_close: nothing it offered can be answered any more.
    case 'session.ended': return { ...s, status: 'ended', approvals: [] }
    default: return s
  }
}

/** The connection was replaced: nothing from before it is kept or trusted. */
export const resetFeed = (s: FeedState): FeedState => ({
  ...emptyFeed, nextId: s.nextId, epoch: s.epoch, status: s.epoch === null ? 'waiting' : 'reconnecting',
})

/** Auto-follow of the newest line. `seen` is the line counter the reader had at the bottom. */
export type Follow = { following: boolean; seen: number }
export const followOnLines = (f: Follow, nextId: number): Follow => (f.following ? { following: true, seen: nextId } : f)
export const followOnScroll = (f: Follow, atBottom: boolean, nextId: number): Follow =>
  atBottom ? { following: true, seen: nextId } : f.following ? { following: false, seen: f.seen } : f
export const unseen = (f: Follow, nextId: number) => Math.max(0, nextId - f.seen)
