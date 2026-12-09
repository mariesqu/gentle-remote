import type { ControllerEvent } from './reconnect-controller'

export const LOG_CAPACITY = 200
const MAX_MESSAGE = 160

export type EventLog = {
  push(message: string): void
  /** The kept lines, oldest first. The same array until the next push. */
  lines(): string[]
  subscribe(listener: () => void): () => void
}

// One line each: control characters (newlines included) become spaces and a long message is cut.
const clean = (message: string) => message.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, MAX_MESSAGE)

/** A ring buffer of timestamped (UTC `HH:MM:SS`) plain-text lines for the debug screen. */
export function createEventLog(capacity = LOG_CAPACITY, now: () => number = () => Date.now()): EventLog {
  let kept: string[] = []
  const listeners = new Set<() => void>()
  return {
    push(message) {
      const time = new Date(now()).toISOString().slice(11, 19)
      kept = [...kept, `${time} ${clean(message)}`].slice(-capacity)
      for (const listener of [...listeners]) listener()
    },
    lines: () => kept,
    subscribe(listener) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
  }
}

/** One log line for a controller event, or null for none. A frame contributes only its event name
 * and revision number, never its content. */
export function describeEvent(event: ControllerEvent): string | null {
  switch (event.type) {
    case 'reset': return `new connection (generation ${event.gen})`
    case 'log': return event.message
    case 'push': {
      const { event: name, revision } = event.frame
      if (name === 'keepalive') return null
      if (typeof name !== 'string' || !/^[a-z_.]{1,40}$/.test(name)) return 'push ?'
      return typeof revision === 'number' && Number.isSafeInteger(revision) && revision >= 0
        ? `push ${name} rev=${revision}` : `push ${name}`
    }
  }
}
