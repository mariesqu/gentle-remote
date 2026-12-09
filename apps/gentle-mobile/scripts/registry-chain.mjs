// Test support: a locally signed registry chain and a fake `host.info` that serves it (T25b, T14b2).
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, concatBytes } from '@noble/hashes/utils'
import { pinFromPairing } from '../src/registry-pin.ts'

const TAG = Uint8Array.from('gentle-remote/v1/registry-record', (ch) => ch.charCodeAt(0))
const secret = Uint8Array.from({ length: 32 }, () => 1)
const publicKey = p256.getPublicKey(secret, false)

function u64(n) {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false)
  return out
}

/** `n` chained, signed records. A different `salt` gives a different chain under the same key. */
export function chainOf(n, salt = 0) {
  const out = []
  let prev = new Uint8Array(32)
  for (let counter = 1; counter <= n; counter++) {
    const prefix = concatBytes(TAG, u64(counter), prev, new Uint8Array(32).fill((counter + salt) & 0xff), publicKey)
    const signature = p256.sign(sha256(prefix), secret, { lowS: true, prehash: false }).toCompactRawBytes()
    const bytes = concatBytes(prefix, signature)
    out.push(bytes)
    prev = sha256(bytes)
  }
  return out
}

export const b64 = (bytes) => Buffer.from(bytes).toString('base64')
export const pinAt = (chain, counter) => pinFromPairing(chain[counter - 1], sha256(chain[counter - 1]))
/** The head `{counter, digest}` a paired record keeps for the chain's record at `counter`. */
export const headAt = (chain, counter) => ({ counter, digest: bytesToHex(sha256(chain[counter - 1])) })

// A fake host.info: `size` records per page; `claim` overrides the reported head counter. A
// since_counter that names no record is the host's `{error: 'invalid'}`.
export function fakeHost(chain, { size = 256, claim } = {}) {
  const calls = []
  const call = async (params) => {
    calls.push(params)
    if (params.include_head) {
      const last = chain[chain.length - 1]
      return { head: { counter: claim ?? chain.length, digest: bytesToHex(sha256(last)) }, head_record: b64(last) }
    }
    const since = params.since_counter
    if (!Number.isInteger(since) || since < 1 || since > chain.length) return { error: 'invalid' }
    const records = chain.slice(since, since + size).map(b64)
    const head = chain[chain.length - 1]
    return {
      head: { counter: claim ?? chain.length, digest: bytesToHex(sha256(head)) },
      records,
      ...(params.include_pinned ? { pinned_record: b64(chain[since - 1]) } : {}),
    }
  }
  return { call, calls }
}
