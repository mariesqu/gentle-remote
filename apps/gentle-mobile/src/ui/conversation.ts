import type { Follow, Line } from './feed'
import type { Tone } from './theme'

// Pure view model of the conversation: feed lines in, render items out. Nothing here is stored. Text is
// only ever split into plain segments (never interpreted as HTML or links), and a line kind this code does
// not know becomes a quiet note instead of throwing.

export type Item =
  | { id: number; kind: 'user' | 'assistant' | 'note'; text: string }
  /** `long`: more than the preview shows, so the view offers Show all. */
  | { id: number; kind: 'result'; text: string; long: boolean }
  | { id: number; kind: 'tool'; name: string; summary: string; detail: string; status: 'running' | 'done' | 'error' }

/** A result is previewed at this many lines; longer text (or a very long single line) can be expanded. */
export const PREVIEW_LINES = 6
const PREVIEW_CHARS = 400
const SUMMARY_MAX = 80
const oneLine = (s: string) => s.replace(/\s+/g, ' ').trim()
const cut = (s: string, max = SUMMARY_MAX) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)

/** A one-line description of a tool call, e.g. `read /etc/hosts` or `bash: ls -la`. */
export function summarize(name: string, args: string): string {
  let parsed: unknown = null
  try { parsed = JSON.parse(args) } catch { /* a cut or plain args string is shown as it is */ }
  const rec = typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null
  const str = (key: string) => (typeof rec?.[key] === 'string' ? oneLine(rec[key] as string) : '')
  const command = str('command') || str('cmd')
  let tail: string
  if (command) tail = `: ${command}`
  else {
    const first = str('path') || str('file_path') || str('pattern') || str('url') || str('query')
    const rest = rec ? first : oneLine(args)
    tail = rest ? ` ${rest}` : ''
  }
  return cut(`${name}${tail}`)
}

const text = (value: unknown) => (typeof value === 'string' ? value : '')

/** Merge consecutive assistant text, turn tool lines into cards, pass anything unknown through as a note. */
export function toItems(lines: readonly unknown[]): Item[] {
  const items: Item[] = []
  for (const raw of lines) {
    const line = (typeof raw === 'object' && raw !== null ? raw : {}) as Partial<Line> & Record<string, unknown>
    const id = typeof line.id === 'number' ? line.id : -1
    const last = items[items.length - 1]
    switch (line.kind) {
      case 'user': items.push({ id, kind: 'user', text: text(line.text) }); break
      case 'assistant':
        if (last?.kind === 'assistant') items[items.length - 1] = { ...last, text: `${last.text}\n\n${text(line.text)}` }
        else items.push({ id, kind: 'assistant', text: text(line.text) })
        break
      case 'message': {
        const body = text(line.text)
        items.push({ id, kind: 'result', text: body, long: body.split('\n').length > PREVIEW_LINES || body.length > PREVIEW_CHARS })
        break
      }
      case 'tool': {
        const name = text(line.name) || 'tool'
        const args = text(line.args)
        const status = line.status === 'running' || line.status === 'error' ? line.status : 'done'
        items.push({ id, kind: 'tool', name, summary: summarize(name, args), detail: args, status })
        break
      }
      default: items.push({ id, kind: 'note', text: text(line.text) })
    }
  }
  return items
}

export type Segment = { code: boolean; text: string }

/** Split at fenced code blocks. A fence still open (the reply is streaming) runs to the end. */
export function parseBlocks(source: string): Segment[] {
  const out: Segment[] = []
  const push = (code: boolean, body: string) => { if (body.trim() !== '') out.push({ code, text: code ? body.replace(/^\n+|\n+$/g, '') : body.trim() }) }
  const parts = source.split(/^```[^\n]*\n?/m)
  parts.forEach((part, i) => push(i % 2 === 1, i % 2 === 1 ? part.replace(/\n```\s*$/, '').replace(/```\s*$/, '') : part))
  return out
}

/** Split at `code spans`. An unclosed backtick stays text. */
export function parseInline(source: string): Segment[] {
  const out: Segment[] = []
  const re = /`([^`\n]+)`/g
  let at = 0
  for (let m = re.exec(source); m !== null; m = re.exec(source)) {
    if (m.index > at) out.push({ code: false, text: source.slice(at, m.index) })
    out.push({ code: true, text: m[1] })
    at = m.index + m[0].length
  }
  if (at < source.length) out.push({ code: false, text: source.slice(at) })
  return out
}

/** A scroll event of the list. Only the reader's own scroll may stop following: the animated jump to the newest
 * line passes through positions that are not the bottom, and must not count as the reader leaving it. */
export function followOnScrollEvent(f: Follow, e: { atBottom: boolean; byUser: boolean }, nextId: number): Follow {
  if (e.atBottom) return { following: true, seen: nextId }
  return e.byUser && f.following ? { following: false, seen: f.seen } : f
}

/** The state pill of the header. A request waiting for the phone's owner outranks the agent working. */
export function statePill(feed: { working: boolean | null; questionOpen: boolean; approvals: readonly unknown[] }): { text: string; tone: Tone } {
  if (feed.questionOpen || feed.approvals.length > 0) return { text: 'Needs you', tone: 'warn' }
  if (feed.working === true) return { text: 'Working…', tone: 'info' }
  return { text: 'Open', tone: 'ok' }
}
