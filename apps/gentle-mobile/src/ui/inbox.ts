import type { Session } from '../reconnect-controller'
import { relativeTime } from './session-rows'
import type { Tone } from './theme'

// The Inbox: the live sessions of all connected Macs, grouped by what they need from you (Alan's wording).

export type GroupKey = 'needs_you' | 'working' | 'open'
export type MacSessions = { conn: string; label: string; sessions: readonly Session[] }
export type InboxEntry = {
  conn: string; macLabel: string; id: string; title: string; folder: string | null
  group: GroupKey; status: string; pending: number; lastActivityMs: number | null; activity: string | null
}
export type InboxGroup = { key: GroupKey; title: string; tone: Tone; count: number; entries: InboxEntry[] }
export type Inbox = { groups: InboxGroup[]; subtitle: string; total: number; needsYou: number; working: number; multiMac: boolean }

const GROUPS: { key: GroupKey; title: string; tone: Tone; status: string }[] = [
  { key: 'needs_you', title: 'NEEDS YOU', tone: 'warn', status: 'Waiting for you' },
  { key: 'working', title: 'WORKING', tone: 'accent', status: 'Working…' },
  { key: 'open', title: 'OPEN', tone: 'idle', status: 'Open · ready for a message' },
]

export const INBOX_EMPTY = {
  title: 'Nothing needs you',
  body: 'Sessions running on your Macs appear here, grouped by what they need from you.',
} as const

const groupOf = (state: Session['state']): GroupKey =>
  state === 'waiting_approval' ? 'needs_you' : state === 'working' ? 'working' : 'open'

export function inboxSubtitle(needsYou: number, working: number): string {
  const first = needsYou === 0 ? 'Nothing needs you' : needsYou === 1 ? '1 needs you' : `${needsYou} need you`
  return working > 0 ? `${first} · ${working} working` : first
}

/** How many live sessions need you (the badge of the Inbox tab). */
export const needsYouCount = (macs: readonly MacSessions[]): number =>
  macs.reduce((n, mac) => n + mac.sessions.filter(s => s.state === 'waiting_approval').length, 0)

export function buildInbox(macs: readonly MacSessions[], now: number): Inbox {
  const entries: InboxEntry[] = macs.flatMap(mac => mac.sessions.map(s => {
    const group = groupOf(s.state)
    return {
      conn: mac.conn, macLabel: mac.label, id: s.id, title: s.title_or_folder ?? s.id.slice(0, 8), folder: s.cwd_display,
      group, status: GROUPS.find(g => g.key === group)!.status, pending: s.pending_approvals,
      lastActivityMs: s.last_activity_ms, activity: relativeTime(s.last_activity_ms, now),
    }
  }))
  // Newest activity first; no activity last. Array.sort is stable, so ties keep the Mac and host order.
  const at = (e: InboxEntry) => e.lastActivityMs ?? Number.NEGATIVE_INFINITY
  const newest = (a: InboxEntry, b: InboxEntry) => (at(a) === at(b) ? 0 : at(b) > at(a) ? 1 : -1)
  const groups = GROUPS.map(g => {
    const list = entries.filter(e => e.group === g.key).sort(newest)
    return { key: g.key, title: g.title, tone: g.tone, count: list.length, entries: list }
  }).filter(g => g.count > 0)
  const count = (key: GroupKey) => groups.find(g => g.key === key)?.count ?? 0
  const needsYou = count('needs_you')
  const working = count('working')
  return {
    groups, subtitle: inboxSubtitle(needsYou, working), total: entries.length, needsYou, working,
    multiMac: macs.length > 1,
  }
}
