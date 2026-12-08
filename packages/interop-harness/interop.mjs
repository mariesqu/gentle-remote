import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createPublicKey, generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { orca } from './resolve.mjs'

const authPrefix = Buffer.from('gentle-remote/v1/device-proof-p256\0auth\0')
const vector = JSON.parse(readFileSync(new URL('../../docs/vectors/device-proof-p256.json', import.meta.url)))
const bytes = (name, test = {}) => Buffer.from(test[name] ?? vector[name], 'hex')
function verifyVector(test) {
  try {
    const spki = bytes('spki', test)
    if (spki.length !== 91) return false
    const key = createPublicKey({ key: spki, type: 'spki', format: 'der' })
    if (!key.export({ type: 'spki', format: 'der' }).equals(spki)) return false
    const { crv, x, y } = key.export({ format: 'jwk' })
    if (crv !== 'P-256') return false
    const point = Buffer.concat([Buffer.of(4), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')])
    const signature = p256.Signature.fromDER(bytes('signature', test))
    if (!Buffer.from(signature.toDERRawBytes()).equals(bytes('signature', test))) return false
    const message = Buffer.concat([authPrefix, bytes('hash', test)])
    return p256.verify(signature, sha256(message), point, { lowS: true })
  } catch {
    return false
  }
}
assert.ok(Buffer.from(sha256(bytes('transcript'))).equals(bytes('hash')))
assert.ok(Buffer.concat([authPrefix, bytes('hash')]).equals(bytes('message')))
assert.ok(verifyVector({}), 'reference proof must verify')
for (const [name, test] of Object.entries(vector.reject)) {
  assert.ok(!verifyVector(test), name)
}

const deadline = setTimeout(() => { throw new Error('interop deadline exceeded') }, 10_000)
try {
  const load = (path) => import(new URL(path, orca).href)
  const { parsePairingCode } = await load('mobile/src/pairing/pairing.ts')
  const { MOBILE_PAIRED_E2EE_PRIMITIVES: primitives } = await load(
    'mobile/src/transport/encryption/mobile-paired-e2ee-primitives.ts')
  const { createPairedE2EEClientHandshake } = await load(
    'src/shared/remote-runtime/e2ee/paired-e2ee-client-handshake.ts')
  // ADR-0023: the host wraps the unchanged Orca v2 offer in gentle-remote://; as the app does,
  // rewrite only that scheme so Orca's own parser still validates the URL and the payload.
  const link = process.env.GENTLE_REMOTE_TEST_OFFER ?? ''
  assert.match(link, /^gentle-remote:\/\//i, 'the Rust host must emit the gentle-remote:// wrapper')
  const offer = parsePairingCode(`orca://${link.slice('gentle-remote://'.length)}`)
  assert.ok(offer, 'Orca must parse the Rust offer')
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64')
  const scalar = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url')
  const approval = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey

  async function connect(framing) {
    const socket = new WebSocket(offer.endpoint)
    const closed = new Promise(resolve => socket.addEventListener('close', resolve, { once: true }))
    await once(socket, 'open')
    const handshake = createPairedE2EEClientHandshake({
      primitives, hostPublicKeyB64: offer.publicKeyB64, framing, transport: 'direct'
    })
    function exchange(frame) {
      const reply = Promise.race([
        once(socket, 'message').then(([event]) => event.data),
        closed.then(event => { throw new Error(`closed before reply: ${event.code}`) })
      ])
      socket.send(frame)
      return reply
    }
    return { socket, handshake, exchange, closed }
  }

  async function authenticate(connection) {
    const { handshake, exchange } = connection
    assert.equal(handshake.acceptReadyText(await exchange(handshake.helloText())), 'accepted')
    const hash = Buffer.from(handshake.transcriptHashB64(), 'base64')
    assert.equal(hash.length, 32)
    const message = Buffer.concat([authPrefix, hash])
    // Noble 1.9.7 defaults to high-S-permitted for the NIST curve.
    const signature = p256.sign(sha256(message), scalar, { lowS: true }).toDERHex()
    const frame = await exchange(handshake.channel.sealText(JSON.stringify({
      type: 'gentle_device_proof_p256', spki,
      signature: Buffer.from(signature, 'hex').toString('base64')
    })))
    return handshake.classifyAuthReply(handshake.channel.openText(frame))
  }

  const paired = await connect('v2')
  const rpc = async (value) => {
    const { channel } = paired.handshake
    const plaintext = JSON.stringify(value)
    const sealed = channel.sealText(plaintext)
    assert.ok(sealed !== plaintext, 'outbound frame matches its plaintext')
    const ciphertext = await paired.exchange(sealed)
    const opened = channel.openText(ciphertext)
    assert.ok(ciphertext !== opened, 'inbound frame matches its plaintext')
    return JSON.parse(opened)
  }
  assert.deepEqual(await authenticate(paired), { kind: 'authenticated' })
  const method = 'device.registerApprovalKey'
  const { challenge } = await rpc({ method, token: offer.deviceToken })
  assert.equal(Buffer.from(challenge, 'base64').length, 32)
  assert.deepEqual(await rpc({
    method, challenge, algorithm: 'ecdsa-p256',
    spki: approval.export({ type: 'spki', format: 'der' }).toString('base64')
  }), { status: 'paired' })
  console.log('PASS pair: Orca offer and P-256 device proof')
  assert.deepEqual(await rpc({ message: 'phone to Rust' }), { message: 'Rust to phone' })
  console.log('PASS encrypted messages in both directions')
  assert.equal((await paired.closed).reason, 'revoked')

  const denied = await connect('v2')
  const rejection = await authenticate(denied)
  assert.equal(rejection.kind, 'rejected')
  assert.equal(rejection.errorCode, 'unauthorized')
  assert.equal((await denied.closed).reason, 'unauthorized')
  console.log('PASS signed revoke: live session closed and reconnect refused')

  const legacy = await connect('legacy')
  let legacyReplies = 0
  legacy.socket.addEventListener('message', () => legacyReplies++)
  legacy.socket.send(legacy.handshake.helloText())
  assert.equal((await legacy.closed).reason, 'legacy handshake')
  assert.equal(legacyReplies, 0)
  console.log('PASS legacy handshake rejected without ready')
} finally {
  clearTimeout(deadline)
}
