import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { pathToFileURL } from 'node:url'
import { test } from 'node:test'
import vendor from '../../../scripts/vendor/orca-path.cjs'

const pin = pathToFileURL(vendor.locateOrca() + '/')
const mobile = new URL('mobile/', pin)
const shared = new URL('src/shared/', pin)
registerHooks({
  resolve(name, context, next) {
    if (name.startsWith('@orca-mobile/')) return next(new URL(name.slice(13) + '.ts', mobile).href, context)
    if (name.startsWith('@orca-shared/')) return next(new URL(name.slice(13) + '.ts', shared).href, context)
    if (!context.parentURL?.startsWith(pin.href)) return next(name, context)
    if (name === 'expo-crypto') {
      return next('data:text/javascript,export { randomBytes as getRandomBytes } from "node:crypto"', context)
    }
    if (!name.startsWith('.')) return next(name, { ...context, parentURL: import.meta.url })
    try { return next(name, context) } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND') throw error
      return next(name + '.ts', context)
    }
  },
})
const { connectPairing } = await import('../src/pairing-transport.ts')
const { MOBILE_PAIRED_E2EE_PRIMITIVES: crypto } = await import('@orca-mobile/src/transport/encryption/mobile-paired-e2ee-primitives')
const { validateMobileE2EEV2Handshake, encodeMobileE2EEV2Transcript } = await import('@orca-shared/remote-runtime/e2ee/mobile-e2ee-v2-contract')
const { openMobileE2EEV2Frame, sealMobileE2EEV2Frame } = await import('@orca-shared/remote-runtime/e2ee/mobile-e2ee-v2-framing')

const admission = { result: { status: 'admitted' } }
const refusal = { error: 'unauthorized' }
const key = crypto.generateKeyPair()
function fixture(mode, change = {}) {
  const offer = {
    v: 2, scope: 'mobile', endpoint: 'https://unused.example', deviceToken: 'app-invite-fixture',
    publicKeyB64: crypto.encodeBase64(key.publicKey),
    relay: {
      v: 1, e2eeFraming: 2, directorUrl: 'https://director.example', cellUrl: 'https://cell.example',
      assignmentEpoch: 1, relayHostId: 'abcdefghijklmnop', inviteToken: 'x'.repeat(43),
      inviteExpiresAt: Date.now() + 60_000,
    },
    ...change,
  }
  const code = Buffer.from(JSON.stringify(offer)).toString('base64url')
  let step = 0, closes = 0, dials = 0, keys
  const emit = (data) => queueMicrotask(() => socket.onmessage?.({ data }))
  const socket = {
    readyState: 0,
    close() { closes++; this.readyState = 3 },
    send(frame) {
      const current = step++
      if (current === 0) {
        assert.deepEqual(JSON.parse(frame), { type: 'relay-auth', v: 1, mode: 'connect', credential: offer.relay.inviteToken })
        if (mode === 'hangup') return queueMicrotask(() => socket.onclose?.({ reason: 'private details' }))
        if (mode === 'timeout') return
        const hello = { type: 'relay-hello', ok: true, credentialKind: 'invite', leaseExpiresAt: Date.now() + 60_000 }
        if (mode === 'resume') Object.assign(hello, { credentialKind: 'resume', acceptedCredentialVersion: 1, acceptedAs: 'current', resumeExpiresAt: hello.leaseExpiresAt })
        if (mode === 'badHello') hello.leaseExpiresAt = 'invalid'
        emit(JSON.stringify(hello))
      } else if (current === 1) {
        const hello = JSON.parse(frame)
        assert.equal(hello.context.transport, 'relay')
        assert.equal(hello.context.relayHostId, offer.relay.relayHostId)
        const ready = {
          type: 'e2ee_ready', v: 2, desktopPublicKeyB64: offer.publicKeyB64,
          clientNonceB64: hello.clientNonceB64, desktopNonceB64: crypto.encodeBase64(crypto.randomBytes(32)),
          selection: { framing: 2, payloadKinds: ['text', 'binary'] }, context: hello.context,
        }
        const hs = validateMobileE2EEV2Handshake(hello, ready)
        assert.ok(hs)
        keys = crypto.deriveV2KeySchedule({
          sharedSecret: crypto.deriveSharedKey(key.secretKey, hs.clientPublicKey),
          transcript: encodeMobileE2EEV2Transcript(hs), clientNonce: hs.clientNonce, desktopNonce: hs.desktopNonce,
        })
        if (mode === 'badReady') ready.desktopPublicKeyB64 = crypto.encodeBase64(new Uint8Array(32))
        emit(JSON.stringify(ready))
      } else {
        const counter = BigInt(current - 2)
        assert.ok(frame instanceof Uint8Array || frame instanceof ArrayBuffer)
        const plaintext = openMobileE2EEV2Frame({
          frame: new Uint8Array(frame), key: keys.mobileToDesktopKey, sessionId: keys.sessionId,
          direction: 'mobile-to-desktop', payloadKind: 'binary', expectedCounter: counter, openSecretbox: crypto.openSecretbox,
        })
        assert.equal(new TextDecoder().decode(plaintext), current === 2 ? offer.deviceToken : '{"method":"host.info"}')
        if (current > 2 && mode === 'replyTimeout') return
        const payload = new TextEncoder().encode(JSON.stringify(current === 2 && mode !== 'refused' ? admission : refusal))
        emit(sealMobileE2EEV2Frame({
          payload, key: keys.desktopToMobileKey, sessionId: keys.sessionId, direction: 'desktop-to-mobile',
          payloadKind: 'binary', counter, sealSecretbox: crypto.sealSecretbox,
        }).buffer)
        if (current > 2 && mode === 'finalReply') queueMicrotask(() => socket.onclose?.({ code: 1000 }))
      }
    },
  }
  return {
    code, get dials() { return dials }, get closes() { return closes }, get step() { return step },
    hash: () => crypto.encodeBase64(keys.transcriptHash),
    options: {
      handshakeTimeoutMs: mode === 'timeout' ? 25 : 1000, replyTimeoutMs: 25,
      createSocket(url) {
        dials++
        assert.equal(url, `wss://cell.example/v1/connect/${offer.relay.relayHostId}`)
        queueMicrotask(() => { socket.readyState = 1; socket.onopen?.() })
        return socket
      },
    },
  }
}

for (const format of ['raw', 'orca://pair']) {
  test(`admits a ${format} offer and exchanges sealed binary JSON`, async () => {
    const f = fixture()
    const session = await connectPairing(format === 'raw' ? f.code : `orca://pair?code=${f.code}`, f.options)
    try {
      assert.equal(session.transcriptHash, f.hash())
      session.send({ method: 'host.info' })
      assert.deepEqual(await session.receive(), refusal)
      assert.equal(f.closes, 0)
    } finally { session.close() }
    session.close()
    assert.equal(f.closes, 1)
    await assert.rejects(session.receive(), { message: 'Pairing connection closed' })
  })
}

for (const change of [{ v: 1 }, { relay: undefined }, { scope: 'runtime' }, { scope: undefined }]) {
  test(`rejects unsupported offer ${JSON.stringify(Object.keys(change))}: ${Object.values(change)[0]}`, async () => {
    const f = fixture(undefined, change)
    await assert.rejects(connectPairing(f.code, f.options), { message: 'Invalid or expired mobile relay pairing code' })
    assert.equal(f.dials, 0)
  })
}

test('rejects an expired offer before opening a socket', async () => {
  const sample = JSON.parse(Buffer.from(fixture().code, 'base64url'))
  const f = fixture(undefined, { relay: { ...sample.relay, inviteExpiresAt: Date.now() - 1 } })
  await assert.rejects(connectPairing(f.code, f.options), { message: 'Invalid or expired mobile relay pairing code' })
  assert.equal(f.dials, 0)
})

for (const [mode, sent, message] of [
  ['resume', 1, 'Relay did not accept the pairing invite'],
  ['badHello', 1, 'Invalid relay hello'],
  ['badReady', 2, 'Invalid E2EE v2 ready'],
  ['refused', 3, 'Host refused pairing admission'],
  ['hangup', 1, 'Pairing connection closed'],
  ['timeout', 1, 'Pairing handshake timed out'],
]) {
  test(`${mode} fails closed`, async () => {
    const f = fixture(mode)
    await assert.rejects(connectPairing(f.code, f.options), { message })
    assert.equal(f.step, sent)
    assert.equal(f.closes, 1)
  })
}

for (const cancel of [false, true]) {
  test(`orderly EOF ${cancel ? 'discards a cancelled reply' : 'preserves a final reply exactly once'}`, async () => {
    const f = fixture('finalReply')
    const session = await connectPairing(f.code, f.options)
    session.send({ method: 'host.info' })
    await Promise.resolve() // Both WebSocket events run before receive.
    if (cancel) session.close()
    else assert.deepEqual(await session.receive(), refusal)
    await assert.rejects(session.receive(), { message: 'Pairing connection closed' })
    assert.equal(f.closes, 1)
  })
}

for (const late of [false, true]) {
  test(`${late ? 'late arrival times out' : 'on-time reply survives a late read'}`, async t => {
    const f = fixture()
    const session = await connectPairing(f.code, f.options)
    let now = Date.now()
    t.mock.method(Date, 'now', () => now)
    session.send({ method: 'host.info' })
    if (late) now += f.options.replyTimeoutMs + 1
    await Promise.resolve()
    if (late) await assert.rejects(session.receive(), { message: 'Pairing reply timed out' })
    else {
      now += f.options.replyTimeoutMs + 1
      assert.deepEqual(await session.receive(), refusal)
      session.close()
    }
    assert.equal(f.closes, 1)
  })
}

test('a missing application reply times out and closes the session', async () => {
  const f = fixture('replyTimeout')
  const session = await connectPairing(f.code, f.options)
  session.send({ method: 'host.info' })
  await assert.rejects(session.receive(), { message: 'Pairing reply timed out' })
  assert.equal(f.closes, 1)
})
