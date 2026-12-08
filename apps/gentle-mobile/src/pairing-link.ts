// Same cap as Orca's PAIRING_INPUT_MAX_CHARACTERS
// (src/shared/remote-runtime/pairing/mobile-pairing-protocol-limits.ts).
const MAX_INPUT = 128 * 1024 + 1024
const LINK = /^(?:gentle-remote|orca):\/\/pair(?:[?/#]|$)/i

// Cheap gate only: connectPairing does the full validation. Never log the value.
export function pairingLinkFrom(value: string): string | null {
  const link = value.trim()
  return link.length > 0 && link.length <= MAX_INPUT && LINK.test(link) ? link : null
}

export type GateState = { ready: boolean | null; busy: boolean }

// A link that cold-starts the app can arrive before launch recovery finishes: hold the latest one
// until ready, then release it once. A running attempt or an activated pairing drops it.
export function linkGate() {
  let held: string | null = null
  return {
    offer(value: string, state: GateState): string | null {
      const link = pairingLinkFrom(value)
      if (!link || state.busy) return null
      if (state.ready !== true) {
        held = link
        return null
      }
      return link
    },
    release(state: GateState): string | null {
      if (state.ready !== true) return null
      const link = held
      held = null
      return link && !state.busy ? link : null
    },
  }
}

// Returns a function that is true on its first call only (barcode event bursts).
export function oneShot(): () => boolean {
  let taken = false
  return () => (taken ? false : (taken = true))
}
