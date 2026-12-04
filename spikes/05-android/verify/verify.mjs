// Host-side verification of a signature produced on the phone.
// Usage: node verify.mjs <evidence.log> <spkiLabel>   (spkiLabel: PUBKEY_SPKI_B64 | CTL_NOAUTH_KEY pubSPKI_B64)
// Reads MSG_UTF8_B64 / SIG_DER_B64 from the log, verifies with Node crypto (ECDSA P-256 + SHA-256 DER), prints a verdict.
// A tampered message must NOT verify (negative check).
import crypto from 'node:crypto'
import fs from 'node:fs'

const [file, label] = process.argv.slice(2)
const text = fs.readFileSync(file, 'utf8')
const grab = (key) => {
  const re = new RegExp(`${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=([A-Za-z0-9+/=]+)`, 'g')
  const all = [...text.matchAll(re)]
  return all.length ? all[all.length - 1][1] : null
}
const spki = grab(label)
const msg = grab('MSG_UTF8_B64')
const sig = grab('SIG_DER_B64')
if (!spki || !msg || !sig) {
  console.log(JSON.stringify({ file, verdict: 'NO_SIGNATURE_IN_LOG', haveSpki: !!spki, haveMsg: !!msg, haveSig: !!sig }))
  process.exit(2)
}
const key = crypto.createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' })
const m = Buffer.from(msg, 'base64')
const s = Buffer.from(sig, 'base64')
const ok = crypto.verify('sha256', m, key, s)
const tampered = crypto.verify('sha256', Buffer.concat([m, Buffer.from('!')]), key, s)
console.log(JSON.stringify({
  file,
  keyType: key.asymmetricKeyType,
  curve: key.asymmetricKeyDetails?.namedCurve,
  messageUtf8: m.toString('utf8'),
  sigDerLen: s.length,
  verifies: ok,
  tamperedVerifies: tampered,
  verdict: ok && !tampered ? 'HOST_VERIFY_OK' : 'HOST_VERIFY_FAIL'
}))
process.exit(ok && !tampered ? 0 : 1)
