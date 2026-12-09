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
    if (name === 'expo-modules-core') return next('data:text/javascript,export const requireNativeModule = () => globalThis.pairingKeys', context)
    if (name === '@react-native-async-storage/async-storage') return next('data:text/javascript,export default globalThis.pairingStorage', context)
    if (name === 'expo-secure-store') {
      return next('data:text/javascript,export const setItemAsync=(k,v)=>globalThis.pairingSecrets.set(k,v),getItemAsync=k=>globalThis.pairingSecrets.get(k),deleteItemAsync=k=>globalThis.pairingSecrets.remove(k)', context)
    }
    if (name === 'expo-crypto') {
      return next('data:text/javascript,export { randomBytes as getRandomBytes } from "node:crypto"', context)
    }
    if (!name.startsWith('.')) return next(name, context.parentURL?.startsWith(pin.href) ? { ...context, parentURL: import.meta.url } : context)
    try { return next(name, context) } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND' || name.endsWith('.ts')) throw error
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
function fixture(mode, change = {}, respond) {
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
        const request = new TextDecoder().decode(plaintext)
        if (current === 2) assert.equal(request, offer.deviceToken)
        else if (!respond) assert.equal(request, '{"method":"host.info"}')
        if (current > 2 && mode === 'replyTimeout') return
        const reply = current > 2 && respond ? respond(JSON.parse(request), current - 3)
          : current === 2 && mode !== 'refused' ? admission : refusal
        if (reply === undefined) return
        const payload = new TextEncoder().encode(JSON.stringify(reply))
        emit(sealMobileE2EEV2Frame({
          payload, key: keys.desktopToMobileKey, sessionId: keys.sessionId, direction: 'desktop-to-mobile',
          payloadKind: 'binary', counter, sealSecretbox: crypto.sealSecretbox,
        }).buffer)
        if (current > 2 && mode === 'finalReply') queueMicrotask(() => socket.onclose?.({ code: 1000 }))
      }
    },
  }
  const seal = (reply) => sealMobileE2EEV2Frame({
    payload: new TextEncoder().encode(JSON.stringify(reply)), key: keys.desktopToMobileKey, sessionId: keys.sessionId,
    direction: 'desktop-to-mobile', payloadKind: 'binary', counter: BigInt(step - 2), sealSecretbox: crypto.sealSecretbox,
  }).buffer
  return {
    // Host-initiated sealed frame and close, as sent after local consent.
    push: (reply) => emit(seal(reply)),
    hangup: (code) => queueMicrotask(() => socket.onclose?.({ code })),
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

const wrap = {
  raw: (code) => code,
  'orca://pair': (code) => `orca://pair?code=${code}`,
  'gentle-remote://pair': (code) => `gentle-remote://pair?code=${code}`,
  'GENTLE-REMOTE://pair (padded)': (code) => `  GENTLE-REMOTE://pair?code=${code}  `,
}
for (const format of Object.keys(wrap)) {
  test(`admits a ${format} offer and exchanges sealed binary JSON`, async () => {
    const f = fixture()
    const session = await connectPairing(wrap[format](f.code), f.options)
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

test('rejects a gentle-remote URL with a wrong host or a bad leading code before dialing', async () => {
  const f = fixture()
  for (const input of [
    `gentle-remote://pairing?code=${f.code}`,
    `gentle-remote://pair/x?code=${f.code}`,
    `gentle-remote://pair?code=!!!&code=${f.code}`,
    'gentle-remote://pair',
  ]) {
    await assert.rejects(connectPairing(input, f.options), { message: 'Invalid or expired mobile relay pairing code' }, input)
  }
  assert.equal(f.dials, 0)
})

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

test('receive(timeoutMs) waits for one unsolicited frame; bare receive still needs a request', async () => {
  const f = fixture()
  const session = await connectPairing(f.code, f.options)
  await assert.rejects(session.receive(), { message: 'No pairing reply available' })
  const frame = session.receive(1000)
  f.push({ result: { status: 'activated' } })
  assert.deepEqual(await frame, { result: { status: 'activated' } })
  assert.equal(f.closes, 0)
  session.close()
  assert.equal(f.closes, 1)
})

const fingerprint = Array(16).fill('abcd').join(' ')
const challenges = [Buffer.alloc(32, 251), Buffer.alloc(32, 255)]
const fixtureKey = i => ({
  spki: i ? '/w==' : '+w==', securityLevel: 'tee',
  attestationChain: i ? ['Aw==', 'BA=='] : ['AQ==', 'Ag=='],
})
const journal = new Map(), aliases = new Map()
globalThis.pairingStorage = {
  getItem: async key => journal.get(key) ?? null,
  setItem: async (key, value) => { journal.set(key, value) },
  removeItem: async key => { journal.delete(key) },
}
globalThis.pairingKeys = {
  publicKey: async alias => aliases.get(alias)?.spki ?? null,
  delete: async alias => { aliases.delete(alias) },
}

// The secure store stands in for expo-secure-store (Android Keystore-wrapped); it is not the journal.
const secrets = new Map()
globalThis.pairingSecrets = {
  get: async key => secrets.get(key) ?? null,
  set: async (key, value) => { secrets.set(key, value) },
  remove: async key => { secrets.delete(key) },
}
const TOKEN = Buffer.alloc(32, 7).toString('base64url')
const head = { counter: 43, digest: '08'.repeat(32) }
const activation = { result: { status: 'activated', head, resume_token: TOKEN } }
const withoutToken = { result: { status: 'activated', head } }
const RECONNECT_LOST = '; reconnect unavailable, re-pair later'
const confirmFailures = { declined: 'Host refused activation', retryCleanup: 'Restart the app to clear pending pairing keys' }
const unconfirmed = 'Not confirmed — check the host; if it shows `Committed registry head`, the phone is paired. Otherwise re-pair.'
const earlier = { conn: 'gr-conn-' + '1'.repeat(32), approve: 'gr-approve-' + '2'.repeat(32), state: 'activated' }
for (const mode of ['activated', 'version', 'malformed', 'reused', 'refused', 'badFingerprint', 'software', 'retryCleanup', 'lost', 'silent', 'badFrame', 'declined', 'late', 'markerFails', 'slotsFail', 'unrecorded', 'killed', 'killedOne', 'corrupt', 'dropAfterRegister', 'protectFails', 'protectOne', 'noToken', 'badToken', 'secretFails']) {
  test(`attested registration: ${mode}`, async t => {
    const { pairWithHost, recoverPairingAliases } = await import('../src/pairing-registration.ts')
    let snapshot
    secrets.clear()
    const requests = [], statuses = [], generated = [], deleted = []
    for (const [index, name, prefix] of [[0, 'generateConnection', 'conn'], [1, 'generateApproval', 'approve']]) {
      globalThis.pairingKeys[name] = async (alias, hex) => {
        assert.match(alias, new RegExp(`^gr-${prefix}-[a-f0-9]{32}$`))
        assert.ok([...journal.values()].includes(alias))
        assert.equal(hex, challenges[index].toString('hex'))
        if (mode === 'software') throw { code: 'ERR_SOFTWARE_ONLY' }
        generated.push(alias)
        // A token left under an alias that is later deleted must go with it.
        if (prefix === 'conn' && (mode === 'declined' || mode === 'retryCleanup')) secrets.set(`gentle-resume-${alias}`, TOKEN)
        const key = fixtureKey(index)
        aliases.set(alias, key)
        return key
      }
    }
    t.mock.method(globalThis.pairingKeys, 'delete', async alias => {
      deleted.push(alias)
      if ((mode === 'retryCleanup' || mode === 'protectOne') && alias === generated[0] && deleted.length === 1) throw new Error('provider detail')
      aliases.delete(alias)
    })
    globalThis.pairingKeys.signConnection = async (alias, hash) => {
      assert.equal(alias, generated[0])
      assert.equal(hash, Buffer.from(f.hash(), 'base64').toString('hex'))
      return '3006020101020101'
    }
    // The invite is spent at admission: an offer that expires right after pending must not cut the wait.
    const relay = { ...JSON.parse(Buffer.from(fixture().code, 'base64url')).relay, inviteExpiresAt: Date.now() + 400 }
    const f = fixture(undefined, mode === 'late' ? { relay } : {}, (request, step) => {
      requests.push(request)
      if (mode === 'refused' && step === 4) return refusal
      if (mode === 'dropAfterRegister' && step === 4) {
        // The app may be killed right now: both slots must already be protected.
        snapshot = new Map(journal)
        setTimeout(() => f.hangup(1005), 5)
        return undefined
      }
      return { result: [
        { versions: [mode === 'version' ? 'other' : 'pairing-provisional-1'], features: [], head: { counter: 42, digest: '07'.repeat(32) } },
        { challenge: mode === 'malformed' ? challenges[0].toString('base64url') : challenges[0].toString('base64') },
        { status: 'connection_bound' },
        { challenge: challenges[mode === 'reused' ? 0 : 1].toString('base64') },
        { status: 'pending', fingerprint: mode === 'badFingerprint' ? 'private\ninvalid' : fingerprint },
      ][step] }
    })
    const afterConfirm = {
      activated: () => { f.push(activation); f.hangup(1005) }, lost: () => f.hangup(1005),
      late: () => { f.push(activation); f.hangup(1005) }, markerFails: () => f.push(activation), slotsFail: () => f.push(activation),
      retryCleanup: () => f.push(refusal), declined: () => f.push(refusal),
      badFrame: () => f.push({ result: { status: 'activated' } }), unrecorded: () => f.hangup(1005), killed: () => f.push(refusal),
      noToken: () => f.push(withoutToken), badToken: () => f.push({ result: { ...activation.result, resume_token: 'short' } }),
      secretFails: () => f.push(activation),
      killedOne: () => f.push(refusal), corrupt: () => f.push(activation),
    }[mode]
    // An earlier attempt died after `pending`: post-pending slots, no record. The host may have committed them.
    const old = { conn: 'gr-conn-' + 'a'.repeat(32), approve: 'gr-approve-' + 'b'.repeat(32) }
    const oldSlots = mode === 'killedOne' ? ['conn'] : ['conn', 'approve']
    const corrupt = `not json {"conn":"gr-conn-${'c'.repeat(32)}"`
    if (mode === 'corrupt') journal.set('gentle-pairing-paired', corrupt)
    if (mode.startsWith('killed')) {
      for (const slot of oldSlots) {
        aliases.set(old[slot], fixtureKey(0))
        journal.set(`gentle-pairing-pending-${slot}`, JSON.stringify({ alias: old[slot], phase: 'post-pending' }))
      }
    }
    if (mode === 'late') journal.set('gentle-pairing-paired', JSON.stringify({ v: 1, records: [earlier] }))
    const originalSet = globalThis.pairingStorage.setItem
    if (mode === 'protectFails' || mode === 'protectOne') {
      const set = globalThis.pairingStorage.setItem
      t.mock.method(globalThis.pairingStorage, 'setItem', async (key, value) => {
        if (value.includes('post-pending') && (mode === 'protectFails' || key.endsWith('approve'))) throw new Error('storage detail')
        return set(key, value)
      })
    }
    if (mode === 'markerFails' || mode === 'unrecorded') {
      t.mock.method(globalThis.pairingStorage, 'setItem', async (key, value) => {
        if (key === 'gentle-pairing-paired') throw new Error('storage detail')
        return originalSet(key, value)
      })
    }
    const failSlots = (mode === 'slotsFail' || mode === 'markerFails' || mode === 'unrecorded') && t.mock.method(globalThis.pairingStorage, 'removeItem', async key => {
      if (key.startsWith('gentle-pairing-pending-') && statuses.some(status => status.startsWith('awaiting host confirmation'))) throw new Error('storage detail')
      journal.delete(key)
    })
    if (mode === 'secretFails') {
      t.mock.method(globalThis.pairingSecrets, 'set', async () => { throw new Error('keystore detail') })
    }
    const flow = pairWithHost(f.code, 'Fixture phone', status => {
      statuses.push(status)
      if (status.startsWith('awaiting host confirmation') && afterConfirm) setTimeout(afterConfirm, mode === 'late' ? 600 : 5)
    }, mode === 'silent' ? { ...f.options, confirmTimeoutMs: 25 } : f.options)
    const prelude = ['admitted', 'connection_bound', `pending (fingerprint ${fingerprint})`,
      // The operator compares this fingerprint with the host's while answering its prompt.
      `awaiting host confirmation (fingerprint ${fingerprint})`]
    if (mode.startsWith('killed')) {
      // Adopted as unconfirmed (either side may be absent), never deleted; the failed second attempt deletes only its own keys.
      await assert.rejects(flow, { message: 'Host refused activation' })
      assert.deepEqual(deleted.sort(), [...generated].sort())
      assert.deepEqual([...aliases.keys()].sort(), oldSlots.map(slot => old[slot]).sort())
      assert.deepEqual(JSON.parse(journal.get('gentle-pairing-paired')), {
        v: 1, records: [{ ...Object.fromEntries(oldSlots.map(slot => [slot, old[slot]])), state: 'unconfirmed' }],
      })
      assert.equal(journal.size, 1)
      aliases.clear()
      journal.clear()
    } else if (mode === 'markerFails' || mode === 'slotsFail' || mode === 'unrecorded') {
      // The host already trusts these keys: never delete them, whatever the local record does.
      assert.deepEqual(await flow, { fingerprint, outcome: mode === 'unrecorded' ? 'unconfirmed' : 'activated', reconnect: mode !== 'unrecorded' })
      assert.deepEqual(statuses, [...prelude, mode === 'unrecorded' ? `${unconfirmed} (local record failed; keys kept)`
        : 'activated (local record failed; keys kept)'])
      assert.deepEqual(deleted, [])
      assert.equal(aliases.size, 2)
      failSlots.mock.restore()
      globalThis.pairingStorage.setItem = originalSet
      // Next launch, whatever failed: the marker (slotsFail) or the post-pending phase (markerFails) keeps the keys.
      assert.equal(journal.size, mode === 'slotsFail' ? 3 : 2)
      assert.equal(await recoverPairingAliases(), true)
      assert.deepEqual(deleted, [])
      assert.equal(aliases.size, 2)
      assert.equal(journal.size, mode === 'slotsFail' ? 1 : 2)
      aliases.clear()
      journal.clear()
    } else if (mode === 'protectOne') {
      // Only one protect write landed and `register` was never sent: the keys are provably uncommitted,
      // so no slot may stay post-pending even though the first key delete failed.
      await assert.rejects(flow, { message: confirmFailures.retryCleanup })
      assert.equal(journal.get('gentle-pairing-pending-conn'), generated[0])
      assert.equal(journal.has('gentle-pairing-paired'), false)
      assert.equal(await recoverPairingAliases(), true)
      assert.equal(journal.size, 0)
    } else if (['activated', 'late', 'corrupt', 'noToken', 'secretFails'].includes(mode)) {
      // Without a stored token the pairing still activates, and the result says reconnecting is unavailable.
      const reconnect = !['noToken', 'secretFails'].includes(mode)
      assert.deepEqual(await flow, { fingerprint, outcome: 'activated', reconnect })
      assert.deepEqual(statuses, [...prelude, `activated (head 43, digest ${'08'.repeat(4)})${reconnect ? '' : RECONNECT_LOST}`])
      const { resumeTokenFor } = await import('../src/resume-credential.ts')
      assert.equal(await resumeTokenFor(generated[0]), reconnect ? TOKEN : null)
      // The token lives only in the secure store, keyed by the connection alias; never in the marker or slots.
      assert.deepEqual([...secrets.keys()], reconnect ? [`gentle-resume-${generated[0]}`] : [])
      assert.ok(![...journal.values()].some(value => value.includes(TOKEN)))
      assert.deepEqual(deleted, [])
      assert.equal(aliases.size, 2)
      // Pending slots are cleared; the only record is a marker holding aliases and head, no key material.
      // Earlier pairings are never overwritten.
      assert.deepEqual(JSON.parse(journal.get('gentle-pairing-paired')), { v: 1, records: [...(mode === 'late' ? [earlier] : mode === 'corrupt' ? [{ conn: 'gr-conn-' + 'c'.repeat(32), state: 'unconfirmed' }] : []), {
        conn: generated[0], approve: generated[1], state: 'activated', head: { counter: 43, digest: '08'.repeat(32) },
        // What a reconnect dials, from the offer; no invite token or other secret.
        host: { cellUrl: 'https://cell.example', directorUrl: 'https://director.example', relayHostId: 'abcdefghijklmnop', hostKeyB64: crypto.encodeBase64(key.publicKey) },
      }] })
      assert.equal(journal.size, mode === 'corrupt' ? 2 : 1)
      if (mode === 'corrupt') assert.ok(journal.get('gentle-pairing-paired.quarantine').includes(corrupt))
      assert.equal(await recoverPairingAliases(), true)
      assert.equal(aliases.size, 2)
      aliases.clear() // Kept keys must not leak into later cases.
      journal.clear()
    } else if (['lost', 'silent', 'badFrame', 'badFingerprint', 'dropAfterRegister', 'badToken'].includes(mode)) {
      // Ambiguous: the host may have committed, so keep both keys as `unconfirmed`. A malformed or
      // missing reply to `register` does not prove the host refused, and has no fingerprint to return.
      const early = mode === 'badFingerprint' || mode === 'dropAfterRegister'
      // A malformed token is a malformed activation: the host may have committed, so keys are kept
      // as `unconfirmed` and nothing is stored (the same rule as any malformed activation frame).
      assert.deepEqual(await flow, { fingerprint: early ? null : fingerprint, outcome: 'unconfirmed', reconnect: false })
      assert.equal(secrets.size, 0)
      assert.deepEqual(statuses, [...(early ? prelude.slice(0, 2) : prelude), unconfirmed])
      if (mode === 'dropAfterRegister') {
        for (const slot of ['conn', 'approve']) assert.equal(JSON.parse(snapshot.get(`gentle-pairing-pending-${slot}`)).phase, 'post-pending')
        journal.clear() // Simulate a launch after the kill: the snapshot is what survived.
        for (const [key, value] of snapshot) journal.set(key, value)
        assert.equal(await recoverPairingAliases(), true)
        assert.equal(journal.size, 2)
        journal.clear()
        journal.set('gentle-pairing-paired', JSON.stringify({ v: 1, records: [{ conn: generated[0], approve: generated[1], state: 'unconfirmed' }] }))
      }
      assert.deepEqual(deleted, [])
      assert.equal(aliases.size, 2)
      assert.deepEqual(JSON.parse(journal.get('gentle-pairing-paired')),
        { v: 1, records: [{ conn: generated[0], approve: generated[1], state: 'unconfirmed' }] })
      assert.equal(journal.size, 1)
      assert.equal(await recoverPairingAliases(), true)
      assert.deepEqual(deleted, [])
      aliases.clear()
      journal.clear()
    } else if (mode in confirmFailures) {
      await assert.rejects(flow, { message: confirmFailures[mode] })
      assert.deepEqual(statuses, prelude)
      if (mode === 'declined') {
        assert.deepEqual(deleted.sort(), [...generated].sort())
        assert.equal(secrets.size, 0, 'abandoning a pairing removes a token stored under its alias')
      }
      if (mode === 'retryCleanup') {
        assert.deepEqual([...aliases.keys()], [generated[0]])
        assert.deepEqual([...journal.values()], [generated[0]])
        assert.equal(await recoverPairingAliases(), true)
      }
    } else {
      await assert.rejects(flow, { message: {
        version: 'Unsupported pairing protocol', malformed: 'Invalid pairing reply', reused: 'Invalid pairing reply',
        refused: 'Host refused key registration', protectFails: 'ERR_FAILED', software: 'ERR_SOFTWARE_ONLY',
      }[mode] })
      const bound = ['refused', 'reused', 'protectFails'].includes(mode)
      assert.deepEqual(statuses, bound ? ['admitted', 'connection_bound'] : ['admitted'])
      assert.deepEqual(deleted.filter(alias => generated.includes(alias)), generated)
    }
    const register = params => ({ method: 'device.registerApprovalKey', params })
    assert.deepEqual(requests, [
      { method: 'host.info' }, register({ op: 'connection_challenge' }),
      register({ op: 'bind_connection', spki_der: '+w==', proof_der: 'MAYCAQECAQE=', chain_der: ['AQ==', 'Ag=='] }),
      register({ op: 'challenge' }),
      register({ op: 'register', algorithm: 'ecdsa-p256', spki_der: '/w==', chain_der: ['Aw==', 'BA=='], label: 'Fixture phone' }),
    ].slice(0, ({ version: 1, malformed: 2, reused: 4, software: 2, protectFails: 4, protectOne: 4 })[mode] ?? 5))
    assert.equal(f.closes, 1)
    assert.equal(aliases.size, 0)
    assert.equal(journal.size, 0)
  })
}

test('removeResumeToken forgets a stored token and tolerates a missing one', async () => {
  const { storeResumeToken, resumeTokenFor, removeResumeToken } = await import('../src/resume-credential.ts')
  secrets.clear()
  await storeResumeToken('gr-conn-a', TOKEN)
  assert.equal(await resumeTokenFor('gr-conn-a'), TOKEN)
  await removeResumeToken('gr-conn-a')
  assert.equal(await resumeTokenFor('gr-conn-a'), null)
  await removeResumeToken('gr-conn-a')
  assert.equal(secrets.size, 0)
})

test('a wire error recorded before the unsolicited frame is still surfaced', async () => {
  const f = fixture()
  const session = await connectPairing(f.code, f.options)
  const frame = session.receive(1000)
  f.hangup(1005)
  await Promise.resolve()
  f.push({ result: { status: 'activated' } })
  await assert.rejects(frame, { message: 'Pairing connection closed' })
})

test('recovery quarantines a corrupt marker and protects the aliases named in it', async () => {
  const { recoverPairingAliases } = await import('../src/pairing-registration.ts')
  const alias = 'gr-approve-' + 'd'.repeat(32)
  const raw = `{"v":2,"records":["${alias}"]`
  journal.set('gentle-pairing-paired', raw)
  journal.set('gentle-pairing-pending-approve', JSON.stringify({ alias, phase: 'post-pending' }))
  assert.equal(await recoverPairingAliases(), true)
  assert.ok(journal.get('gentle-pairing-paired.quarantine').includes(raw))
  assert.deepEqual(JSON.parse(journal.get('gentle-pairing-paired')), { v: 1, records: [{ approve: alias, state: 'unconfirmed' }] })
  journal.clear()
})

test('a failed quarantine write resets nothing and deletes nothing', async t => {
  const { recoverPairingAliases } = await import('../src/pairing-registration.ts')
  const deleted = []
  globalThis.pairingKeys.delete = async alias => { deleted.push(alias) }
  const raw = 'corrupt gr-conn-' + 'e'.repeat(32)
  journal.set('gentle-pairing-paired', raw)
  journal.set('gentle-pairing-pending-conn', JSON.stringify({ alias: 'gr-conn-' + 'e'.repeat(32), phase: 'post-pending' }))
  const set = globalThis.pairingStorage.setItem
  t.mock.method(globalThis.pairingStorage, 'setItem', async (key, value) => {
    if (key.endsWith('.quarantine')) throw new Error('storage detail')
    return set(key, value)
  })
  assert.equal(await recoverPairingAliases(), false)
  assert.equal(journal.get('gentle-pairing-paired'), raw)
  assert.equal(journal.has('gentle-pairing-paired.quarantine'), false)
  assert.deepEqual(deleted, [])
  journal.clear()
})

test('refuses to start when earlier post-pending keys cannot be recorded', async t => {
  const { pairWithHost } = await import('../src/pairing-registration.ts')
  const f = fixture()
  const slot = JSON.stringify({ alias: 'gr-conn-' + 'a'.repeat(32), phase: 'post-pending' })
  journal.set('gentle-pairing-pending-conn', slot)
  t.mock.method(globalThis.pairingStorage, 'setItem', async () => { throw new Error('storage detail') })
  await assert.rejects(pairWithHost(f.code, 'Fixture phone', () => {}, f.options),
    { message: 'Earlier pairing keys could not be recorded; restart the app and try again' })
  assert.equal(f.dials, 0)
  assert.equal(journal.get('gentle-pairing-pending-conn'), slot)
  journal.clear()
})

test('pairWithHost surfaces the transport diagnostic for a refused offer', async () => {
  const { pairWithHost } = await import('../src/pairing-registration.ts')
  const f = fixture('refused')
  await assert.rejects(pairWithHost(f.code, 'Fixture phone', () => {}, f.options), { message: 'Host refused pairing admission' })
})
