// Test-only Expo Crypto adapter; no other Orca dependency is substituted.
import { randomBytes } from 'node:crypto'

export function getRandomBytes(length) {
  return new Uint8Array(randomBytes(length))
}
