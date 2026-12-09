import { decodeCanonicalBase64Bytes, encodeBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { bytesToHex } from '@noble/hashes/utils'
import * as SecureStore from 'expo-secure-store'
import { decodePin, encodePin, type Pin } from './registry-pin'

// The registry pin of one paired Mac (T25 wiring). It is not secret, but its integrity matters: the
// secure store keeps it AES-GCM encrypted under a Keystore key, so an edited or swapped value fails to
// read, which the AsyncStorage marker (plain JSON) would not. Key characters: the connection alias fits.
const keyFor = (conn: string) => `gentle-pin-${conn}`

/** `PinCorrupt`: a pin is stored but does not decode (never treated as "no pin").
 * `PinRegression`: a write that would lower the pin or replace it at the same counter. */
export class PinStoreError extends Error {
  constructor(readonly code: 'PinCorrupt' | 'PinRegression') { super(code) }
}

const tails = new Map<string, Promise<void>>()
/** Run `task` after every earlier task of the same connection alias has settled. */
export function serialized<T>(conn: string, task: () => Promise<T>): Promise<T> {
  const run = (tails.get(conn) ?? Promise.resolve()).then(task)
  const settled = run.then(() => {}, () => {})
  tails.set(conn, settled)
  void settled.then(() => { if (tails.get(conn) === settled) tails.delete(conn) })
  return run
}

/** The stored pin, or null when there is none. Throws PinStoreError('PinCorrupt') when one is stored
 * but unreadable. */
export async function loadPin(conn: string): Promise<Pin | null> {
  const stored = await SecureStore.getItemAsync(keyFor(conn))
  if (stored === null) return null
  const bytes = decodeCanonicalBase64Bytes(stored)
  const pin = bytes ? decodePin(bytes) : null
  if (!pin) throw new PinStoreError('PinCorrupt')
  return pin
}

/** Store `next`, which the caller has just verified. Monotonic: a higher counter replaces the pin, an
 * identical pin is a no-op, anything else is refused. One write; callers run inside `serialized`. */
export async function savePin(conn: string, next: Pin): Promise<void> {
  const current = await loadPin(conn)
  if (current) {
    if (next.counter < current.counter) throw new PinStoreError('PinRegression')
    if (next.counter === current.counter) {
      if (bytesToHex(encodePin(next)) === bytesToHex(encodePin(current))) return
      throw new PinStoreError('PinRegression')
    }
  }
  await SecureStore.setItemAsync(keyFor(conn), encodeBase64Bytes(encodePin(next)))
}

/** Forget the pin of a connection alias; a missing pin is not an error. */
export async function removePin(conn: string): Promise<void> {
  await SecureStore.deleteItemAsync(keyFor(conn))
}
