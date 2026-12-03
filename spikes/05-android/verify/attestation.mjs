// Minimal parse of Android key attestation: security levels from the leaf cert's KeyDescription extension (1.3.6.1.4.1.11129.2.1.17).
// Usage: node attestation.mjs <evidence.log>   -> prints per CERT_0 found for each KEYINFO block
import crypto from 'node:crypto'
import fs from 'node:fs'

const text = fs.readFileSync(process.argv[2], 'utf8')
const blocks = text.split(/^=== /m).slice(1)

function readTLV(buf, off) {
  const tag = buf[off]
  let len = buf[off + 1]
  let hdr = 2
  if (len & 0x80) {
    const n = len & 0x7f
    len = 0
    for (let i = 0; i < n; i++) len = (len << 8) | buf[off + 2 + i]
    hdr = 2 + n
  }
  return { tag, hdr, len, start: off + hdr, end: off + hdr + len }
}
const intOf = (buf, t) => {
  let v = 0
  for (let i = t.start; i < t.end; i++) v = (v << 8) | buf[i]
  return v
}
const LEVEL = { 0: 'Software', 1: 'TrustedEnvironment', 2: 'StrongBox' }

for (const b of blocks) {
  const head = b.split('\n')[0]
  const m = b.match(/^CERT_0_DER_B64=(\S+)/m)
  const alias = b.match(/KEYINFO alias=(\S+)/)
  if (!m || !alias) continue
  const x = new crypto.X509Certificate(Buffer.from(m[1], 'base64'))
  const raw = x.raw
  // find the extension OID bytes 2B 06 01 04 01 D6 79 02 01 11
  const oid = Buffer.from('2b06010401d6790201 11'.replace(' ', ''), 'hex')
  const at = raw.indexOf(oid)
  if (at < 0) { console.log(JSON.stringify({ alias: alias[1], error: 'no attestation extension' })); continue }
  let p = at + oid.length
  let t = readTLV(raw, p)
  if (t.tag === 0x01) { p = t.end; t = readTLV(raw, p) } // optional critical BOOLEAN
  const oct = t // OCTET STRING
  const seq = readTLV(raw, oct.start)
  let q = seq.start
  const ver = readTLV(raw, q); q = ver.end
  const attLevel = readTLV(raw, q); q = attLevel.end
  const kmVer = readTLV(raw, q); q = kmVer.end
  const kmLevel = readTLV(raw, q)
  console.log(JSON.stringify({
    run: head,
    alias: alias[1],
    leafPublicKeyType: x.publicKey.asymmetricKeyType,
    attestationVersion: intOf(raw, ver),
    attestationSecurityLevel: LEVEL[intOf(raw, attLevel)],
    keyMintVersion: intOf(raw, kmVer),
    keyMintSecurityLevel: LEVEL[intOf(raw, kmLevel)],
    issuer: x.issuer.split('\n').filter((l) => /CN=|T=|title/i.test(l)).join(' | ')
  }))
}
