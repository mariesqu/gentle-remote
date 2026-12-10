import type { ControllerState, Session } from '../reconnect-controller'
import type { KnownList } from './last-known'
import type { Tone } from './theme'

export type Row = {
  id: string; title: string; folder: string | null; state: Session['state']
  stateLabel: string; tone: Tone; pending: number
  /** "5 min ago" for a live row; always null for a last-known one (the design shows no activity text there). */
  activity: string | null
}

const STATES: Record<Session['state'], { label: string; tone: Tone }> = {
  waiting_approval: { label: 'Needs you', tone: 'warn' },
  working: { label: 'Working', tone: 'info' },
  idle: { label: 'Idle', tone: 'idle' },
  unknown: { label: 'Unknown', tone: 'idle' },
}

export function relativeTime(ms: number | null, now: number): string | null {
  if (ms === null) return null
  const seconds = Math.max(0, now - ms) / 1000
  if (seconds < 60) return 'just now'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  return hours < 24 ? `${hours} h ago` : `${Math.floor(hours / 24)} d ago`
}

const shortId = (id: string) => id.slice(0, 8)

/** One row per live session, in the order the host sent (it sorts: approval, working, idle, recent). */
export function rowsFrom(sessions: readonly Session[], now: number): Row[] {
  return sessions.map(s => ({
    id: s.id, title: s.title_or_folder ?? shortId(s.id), folder: s.cwd_display,
    state: s.state, stateLabel: STATES[s.state].label, tone: STATES[s.state].tone,
    pending: s.pending_approvals, activity: relativeTime(s.last_activity_ms, now),
  }))
}

export function rowsFromKnown(list: KnownList): Row[] {
  return list.sessions.map(s => ({
    id: s.id, title: s.title ?? shortId(s.id), folder: s.folder,
    state: s.state, stateLabel: STATES[s.state].label, tone: STATES[s.state].tone,
    pending: s.pending, activity: null,
  }))
}

export type MacStatus = { text: string; tone: Tone; live: boolean; detail: string | null }

export function macStatus(state: ControllerState): MacStatus {
  switch (state.kind) {
    case 'ready': return {
      text: 'Live', tone: 'ok', live: true, detail: state.unavailable ? "This Mac can't read its session folder." : null,
    }
    case 'connecting': return { text: 'Connecting', tone: 'info', live: false, detail: null }
    case 'backoff': return { text: `Reconnecting in ${Math.ceil(state.delayMs / 1000)} s`, tone: 'warn', live: false, detail: null }
    case 'idle': return { text: 'Not connected', tone: 'idle', live: false, detail: null }
    case 'stopped': {
      const { reason } = state
      switch (reason.kind) {
        case 'revoked': return { text: 'Revoked', tone: 'err', live: false, detail: reason.message }
        case 'needs_confirmation': return { text: 'Trust list not confirmed', tone: 'warn', live: false, detail: 'Confirm the trust list to connect.' }
        case 'trust_list_changed': return {
          text: 'Trust list changed', tone: 'err', live: false,
          detail: "Your Mac's trust list changed unexpectedly. Stop using this connection and check your Mac.",
        }
        case 'repair_needed': return { text: 'Pair again', tone: 'err', live: false, detail: reason.message }
      }
    }
  }
}

/** The saved list is shown while the Mac is being reached again, and only then. */
export const showsLastKnown = (state: ControllerState) => state.kind === 'connecting' || state.kind === 'backoff'
