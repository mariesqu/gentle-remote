import assert from 'node:assert/strict'
import { once } from 'node:events'
import { generateKeyPairSync, sign } from 'node:crypto'
import { orca } from './resolve.mjs'

const deadline = setTimeout(() => { throw new Error('interop deadline exceeded') }, 10_000)
try {
  const load = (path) => import(new URL(path, orca).href)
  const { parsePairingCode } = await load('mobile/src/pairing/pairing.ts')
  const { MOBILE_PAIRED_E2EE_PRIMITIVES: primitives } = await load(
    'mobile/src/transport/encryption/mobile-paired-e2ee-primitives.ts')
  const { createPairedE2EEClientHandshake } = await load(
    'src/shared/remote-runtime/e2ee/paired-e2ee-client-handshake.ts')
  const offer = parsePairingCode(process.env.GENTLE_REMOTE_TEST_OFFER)
  assert.ok(offer, 'Orca must parse the Rust offer')
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const deviceId = publicKey.export({ format: 'jwk' }).x
  const credential = { kind: 'device-key', deviceId, sign: async (bytes) => sign(null, bytes, privateKey) }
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
    const frame = await exchange(await handshake.sealAuth(credential))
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
  console.log('PASS pair: Orca offer and Ed25519 device proof')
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
