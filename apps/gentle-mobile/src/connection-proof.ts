import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { concatBytes, hexToBytes } from '@noble/hashes/utils'

const authPrefix = Uint8Array.from('gentle-remote/v1/device-proof-p256\0auth\0', ch => ch.charCodeAt(0))
// Exact DER header, including the uncompressed SEC1 point marker.
export const P256_SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d03010703420004'

export function deviceProofMessage(transcriptHash: Uint8Array): Uint8Array {
  if (transcriptHash.length !== 32) throw new RangeError('Expected a 32-byte transcript hash')
  return concatBytes(authPrefix, transcriptHash)
}

function parseSignature(derHex: string) {
  const signature = p256.Signature.fromHex(derHex, 'der')
  if (signature.toHex('der') !== derHex.toLowerCase()) throw new Error('Non-canonical DER signature')
  return signature
}

export function normalizeLowS(derHex: string): string {
  return parseSignature(derHex).normalizeS().toHex('der')
}

export function verifyConnectionProof(spkiHex: string, transcriptHash: Uint8Array, derHex: string): boolean {
  try {
    if (spkiHex.length !== 182 || !spkiHex.toLowerCase().startsWith(P256_SPKI_PREFIX)) return false
    const point = hexToBytes(spkiHex.slice(P256_SPKI_PREFIX.length - 2))
    const digest = sha256(deviceProofMessage(transcriptHash))
    const signature = parseSignature(derHex).toBytes('der')
    return p256.verify(signature, digest, point, { format: 'der', lowS: true, prehash: false })
  } catch {
    return false
  }
}
