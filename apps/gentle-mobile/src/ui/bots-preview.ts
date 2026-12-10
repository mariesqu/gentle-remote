import type { Tone } from './theme'

// Sample bots for the preview tab. Fixed data: no network, no actions. Bots are not built yet.

export type BotState = 'needs_you' | 'working' | 'scheduled' | 'rest'
export type Bot = { id: string; name: string; assignment: string; state: BotState; machine: string }

/** A state is always a word as well as a colour. */
export const BOT_STATES: Record<BotState, { label: string; tone: Tone }> = {
  needs_you: { label: 'Needs you', tone: 'warn' },
  working: { label: 'Working', tone: 'accent' },
  scheduled: { label: 'Scheduled', tone: 'info' },
  rest: { label: 'At rest', tone: 'idle' },
}

export const BOTS_BANNER = "Bots run on your Mac. This is a preview of how they'll look here."
export const BOTS_NOTE = 'Preview: bots are coming soon'

export const BOTS: readonly Bot[] = [
  { id: 'inbox-triage', name: 'Inbox triage', assignment: '1 question waiting', state: 'needs_you', machine: 'MacBook Pro' },
  { id: 'dependency-watch', name: 'Dependency watch', assignment: 'Checking 3 repos…', state: 'working', machine: 'MacBook Pro' },
  { id: 'release-notes', name: 'Release notes', assignment: 'Scheduled weekdays 09:00', state: 'scheduled', machine: 'Mac mini' },
  { id: 'docs-sweeper', name: 'Docs sweeper', assignment: 'Last run: Friday, all clear', state: 'rest', machine: 'Mac mini' },
]

export const botsNeedingYou = (bots: readonly Bot[] = BOTS): number => bots.filter(b => b.state === 'needs_you').length
