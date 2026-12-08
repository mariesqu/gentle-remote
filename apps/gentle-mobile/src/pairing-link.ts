// Same cap as Orca's PAIRING_INPUT_MAX_CHARACTERS
// (src/shared/remote-runtime/pairing/mobile-pairing-protocol-limits.ts).
const MAX_INPUT = 128 * 1024 + 1024
const LINK = /^(?:gentle-remote|orca):\/\/pair(?:[?/#]|$)/i

// Cheap gate only: connectPairing does the full validation. Never log the value.
export function pairingLinkFrom(value: string): string | null {
  const link = value.trim()
  return link.length > 0 && link.length <= MAX_INPUT && LINK.test(link) ? link : null
}

// Returns a function that is true on its first call only (barcode event bursts).
export function oneShot(): () => boolean {
  let taken = false
  return () => (taken ? false : (taken = true))
}
