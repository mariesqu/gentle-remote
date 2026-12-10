import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { pathToFileURL } from 'node:url'
import { test } from 'node:test'
import { p256 } from '@noble/curves/p256'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import vendor from '../../../scripts/vendor/orca-path.cjs'

// The modules capture these objects when first imported; the fixtures fill them in below.
globalThis.reconnectKeys = {}
globalThis.reconnectStorage = {}
const pin = pathToFileURL(vendor.locateOrca() + '/')
const mobile = new URL('mobile/', pin)
const shared = new URL('src/shared/', pin)
registerHooks({
  resolve(name, context, next) {
    if (name.startsWith('@orca-mobile/')) return next(new URL(name.slice(13) + '.ts', mobile).href, context)
    if (name.startsWith('@orca-shared/')) return next(new URL(name.slice(13) + '.ts', shared).href, context)
    if (name === 'expo-modules-core') return next('data:text/javascript,export const requireNativeModule = () => globalThis.reconnectKeys', context)
    if (name === '@react-native-async-storage/async-storage') return next('data:text/javascript,export default globalThis.reconnectStorage', context)
    if (name === 'expo-secure-store') {
      return next('data:text/javascript,export const setItemAsync=(k,v)=>globalThis.reconnectSecrets.set(k,v),getItemAsync=async k=>globalThis.reconnectSecrets.get(k)??null,deleteItemAsync=k=>globalThis.reconnectSecrets.delete(k)', context)
    }
    if (name === 'expo-crypto') return next('data:text/javascript,export { randomBytes as getRandomBytes } from "node:crypto"', context)
    if (!name.startsWith('.')) return next(name, context.parentURL?.startsWith(pin.href) ? { ...context, parentURL: import.meta.url } : context)
    try { return next(name, context) } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND' || name.endsWith('.ts')) throw error
      return next(name + '.ts', context)
    }
  },
})
const { connect, ReconnectError } = await import('../src/reconnect.ts')
const { emitNativeTick } = await import('../src/native-timers.ts')
const { P256_SPKI_PREFIX, deviceProofMessage, verifyConnectionProof } = await import('../src/connection-proof.ts')
const { loadRecords, validHost } = await import('../src/pairing-registration.ts')
const { reconnectSession } = await import('../src/reconnect-session.ts')
const { MOBILE_PAIRED_E2EE_PRIMITIVES: crypto } = await import('@orca-mobile/src/transport/encryption/mobile-paired-e2ee-primitives')
const { validateMobileE2EEV2Handshake, encodeMobileE2EEV2Transcript } = await import('@orca-shared/remote-runtime/e2ee/mobile-e2ee-v2-contract')
const { openMobileE2EEV2Frame, sealMobileE2EEV2Frame } = await import('@orca-shared/remote-runtime/e2ee/mobile-e2ee-v2-framing')

const TOKEN = 'R'.repeat(43)
const ALIAS = 'gr-conn-' + '1'.repeat(32)
const hostKey = crypto.generateKeyPair()
const spkiOf = priv => P256_SPKI_PREFIX + bytesToHex(p256.getPublicKey(priv, false)).slice(2)
const phoneKey = p256.utils.randomPrivateKey()
const strangerKey = p256.utils.randomPrivateKey()
const spkiHex = spkiOf(phoneKey)
const spkiB64 = Buffer.from(spkiHex, 'hex').toString('base64')
const dial = {
  cellUrl: 'https://cell.example', directorUrl: 'https://director.example', relayHostId: 'abcdefghijklmnop',
  hostKeyB64: crypto.encodeBase64(hostKey.publicKey),
}
const paired = { conn: ALIAS, approve: 'gr-approve-' + '2'.repeat(32), state: 'activated', host: dial }

const secrets = new Map(), journal = new Map()
globalThis.reconnectSecrets = secrets
Object.assign(globalThis.reconnectStorage, {
  getItem: async key => journal.get(key) ?? null,
  setItem: async (key, value) => { journal.set(key, value) },
  removeItem: async key => { journal.delete(key) },
})
Object.assign(globalThis.reconnectKeys, {
  publicKey: async alias => (alias === ALIAS ? spkiB64 : null),
  signConnection: async (alias, hashHex) => {
    assert.equal(alias, ALIAS)
    return bytesToHex(p256.sign(sha256(deviceProofMessage(hexToBytes(hashHex))), phoneKey).toBytes('der'))
  },
})
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
const decoder = new TextDecoder(), encoder = new TextEncoder()
const result = value => ({ result: value })
const info = { versions: ['serve-provisional-1'], features: ['session.list', 'session.subscribe'], head: { counter: 3, digest: 'ab'.repeat(32) } }

/** A relay plus host. `respond(request, index)` returns the sealed frames to send back, in order. */
function fixture({ kind = 'resume', trust = phoneKey, respond = () => [], hello, helloCode, authReply, burst = false } = {}) {
  let step = 0, inCount = 0n, outCount = 0n, keys, closes = 0, dials = 0, outstanding = 0, proven = false
  const requests = []
  const emit = data => queueMicrotask(() => socket.onmessage?.({ data }))
  const seal = value => sealMobileE2EEV2Frame({
    payload: encoder.encode(JSON.stringify(value)), key: keys.desktopToMobileKey, sessionId: keys.sessionId,
    direction: 'desktop-to-mobile', payloadKind: 'binary', counter: outCount++, sealSecretbox: crypto.sealSecretbox,
  }).buffer
  async function send(frames) {
    if (burst && outstanding > 0) {
      // Every frame is delivered in this one tick, as a socket does when its reader is busy.
      await pause(2)
      for (const frame of frames) {
        if ('result' in frame || 'error' in frame) outstanding--
        socket.onmessage?.({ data: seal(frame) })
      }
      return
    }
    for (const frame of frames) {
      await pause(2)
      if ('result' in frame || 'error' in frame) outstanding--
      emit(seal(frame))
    }
  }
  const socket = {
    readyState: 0,
    close() { closes++; this.readyState = 3 },
    send(frame) {
      const current = step++
      if (current === 0) {
        assert.deepEqual(JSON.parse(frame), { type: 'relay-auth', v: 1, mode: 'connect', credential: TOKEN })
        if (hello === 'hangup') return queueMicrotask(() => socket.onclose?.({ code: 1006 }))
        if (hello === 'silent') return
        if (helloCode !== undefined) return emit(JSON.stringify({ type: 'relay-hello', ok: false, code: helloCode }))
        const reply = { type: 'relay-hello', ok: true, credentialKind: kind, leaseExpiresAt: Date.now() + 60_000 }
        if (kind === 'resume') Object.assign(reply, { acceptedCredentialVersion: 1, acceptedAs: 'current', resumeExpiresAt: reply.leaseExpiresAt })
        emit(JSON.stringify(reply))
      } else if (current === 1) {
        const phone = JSON.parse(frame)
        assert.equal(phone.context.relayHostId, dial.relayHostId)
        const ready = {
          type: 'e2ee_ready', v: 2, desktopPublicKeyB64: dial.hostKeyB64, clientNonceB64: phone.clientNonceB64,
          desktopNonceB64: crypto.encodeBase64(crypto.randomBytes(32)),
          selection: { framing: 2, payloadKinds: ['text', 'binary'] }, context: phone.context,
        }
        const hs = validateMobileE2EEV2Handshake(phone, ready)
        assert.ok(hs)
        keys = crypto.deriveV2KeySchedule({
          sharedSecret: crypto.deriveSharedKey(hostKey.secretKey, hs.clientPublicKey),
          transcript: encodeMobileE2EEV2Transcript(hs), clientNonce: hs.clientNonce, desktopNonce: hs.desktopNonce,
        })
        emit(JSON.stringify(ready))
      } else {
        const request = JSON.parse(decoder.decode(openMobileE2EEV2Frame({
          frame: new Uint8Array(frame), key: keys.mobileToDesktopKey, sessionId: keys.sessionId,
          direction: 'mobile-to-desktop', payloadKind: 'binary', expectedCounter: inCount++, openSecretbox: crypto.openSecretbox,
        })))
        if (!proven) {
          assert.deepEqual(Object.keys(request), ['proof'])
          assert.deepEqual(Object.keys(request.proof), ['spki_der', 'proof_der'])
          // The host checks the signature against its own transcript hash, as the real host does.
          const wireSpki = Buffer.from(request.proof.spki_der, 'base64').toString('hex')
          proven = wireSpki === spkiOf(trust) && verifyConnectionProof(
            wireSpki, keys.transcriptHash, Buffer.from(request.proof.proof_der, 'base64').toString('hex'))
          if (proven) void send([authReply ?? result({ status: 'authenticated' })])
          else void send([{ error: 'unauthorized' }]).then(() => queueMicrotask(() => socket.onclose?.({ code: 1000 })))
          outstanding++
          return
        }
        outstanding++
        assert.equal(outstanding, 1, 'one request in flight')
        requests.push(request)
        void send(respond(request, requests.length - 1))
      }
    },
  }
  return {
    requests, dials: () => dials, closes: () => closes, steps: () => step,
    push: frame => emit(seal(frame)),
    hangup: code => queueMicrotask(() => socket.onclose?.({ code })),
    hash: () => crypto.encodeBase64(keys.transcriptHash),
    options: (extra = {}) => ({
      handshakeTimeoutMs: 1000, requestTimeoutMs: 40, ...extra,
      createSocket(url) {
        dials++
        assert.equal(url, `wss://cell.example/v1/connect/${dial.relayHostId}`)
        queueMicrotask(() => { socket.readyState = 1; socket.onopen?.() })
        return socket
      },
    }),
  }
}
const arrange = () => { secrets.clear(); secrets.set(`gentle-resume-${ALIAS}`, TOKEN) }
const rejectsWith = (promise, code) => assert.rejects(promise, error => error instanceof ReconnectError && error.code === code)

test('reconnects, answers host.info, session.list and subscribe, and delivers pushes in order', async () => {
  arrange()
  const resync = { event: 'session.resync', session_id: 's1', epoch: 'e1', revision: 4, snapshot: { working: true, question_open: false } }
  const event = { event: 'session.event', session_id: 's1', epoch: 'e1', revision: 5, payload: { kind: 'x', data: {} } }
  const entry = { id: 's1', title_or_folder: 'app', cwd_display: '~/app', state: 'working', last_activity_ms: 7, pending_approvals: 0 }
  const f = fixture({ respond: request => ({
    'host.info': [result({ ...info, head_record: 'AA==' })],
    'session.list': [result({ sessions: [entry] })],
    'session.subscribe': [result({ subscribed: true, epoch: 'e1', revision: 4 }), resync, event],
    'session.unsubscribe': [result({ unsubscribed: true })],
  }[request.method]) })
  const pushes = []
  const live = await connect(paired, f.options({ onPush: frame => pushes.push(frame) }))
  assert.equal((await live.hostInfo({ includeHead: true })).head.counter, 3)
  assert.deepEqual((await live.sessionList()).sessions, [entry])
  assert.deepEqual(await live.subscribe('s1', { epoch: 'e0', revision: 2 }), { subscribed: true, epoch: 'e1', revision: 4 })
  await pause(20)
  assert.deepEqual(pushes, [resync, event])
  await live.unsubscribe('s1')
  assert.deepEqual(f.requests, [
    { method: 'host.info', params: { include_head: true } }, { method: 'session.list' },
    { method: 'session.subscribe', params: { session_id: 's1', since: { epoch: 'e0', revision: 2 } } },
    { method: 'session.unsubscribe', params: { session_id: 's1' } },
  ])
  assert.equal(f.closes(), 0)
  live.close()
  assert.equal(f.closes(), 1)
  await rejectsWith(live.hostInfo(), 'closed')
})

const tick = n => ({ event: 'session.event', session_id: 's', epoch: 'e', revision: n, payload: null, truncated: true })

test('a burst of 70 pushes and a reply in one tick is delivered in order', async () => {
  arrange()
  const f = fixture({ burst: true, respond: () => [...Array.from({ length: 70 }, (_, i) => tick(i + 1)), result(info)] })
  const pushes = []
  const live = await connect(paired, f.options({ requestTimeoutMs: 1000, onPush: frame => pushes.push(frame.revision) }))
  const reply = await live.hostInfo()
  assert.equal(reply.head.counter, 3)
  assert.deepEqual(pushes, Array.from({ length: 70 }, (_, i) => i + 1))
  assert.equal(f.closes(), 0)
  live.close()
})

test('more frames than the inbox holds in one tick is a protocol violation', async () => {
  arrange()
  // 260 queued plus the one handed straight to the waiting reader fit; the next overflows.
  const f = fixture({ burst: true, respond: () => [...Array.from({ length: 262 }, (_, i) => tick(i + 1)), result(info)] })
  const reasons = []
  const live = await connect(paired, f.options({ requestTimeoutMs: 1000, onClose: reason => reasons.push(reason.code) }))
  await rejectsWith(live.hostInfo(), 'protocol')
  assert.deepEqual(reasons, ['protocol'])
  assert.equal(f.closes(), 1)
})

test('hostInfo without includeHead sends no params', async () => {
  arrange()
  const f = fixture({ respond: () => [result(info)] })
  const live = await connect(paired, f.options())
  await live.hostInfo()
  assert.deepEqual(f.requests, [{ method: 'host.info' }])
  live.close()
})

test('hostInfoPage sends the pin parameters as given and keeps records, pinned_record and head_record; invalid is host_error', async () => {
  arrange()
  const page = { head: info.head, records: ['AAAA'], pinned_record: 'BBBB', head_record: 'CCCC' }
  const f = fixture({ respond: (_, index) => (index === 0 ? [result(page)] : [{ error: 'invalid' }]) })
  const live = await connect(paired, f.options())
  assert.deepEqual(await live.hostInfoPage({ since_counter: 2, include_pinned: true }), page)
  await assert.rejects(live.hostInfoPage({ since_counter: 9 }), error => error instanceof ReconnectError
    && error.code === 'host_error' && error.detail === 'invalid')
  assert.deepEqual(f.requests, [
    { method: 'host.info', params: { since_counter: 2, include_pinned: true } },
    { method: 'host.info', params: { since_counter: 9 } },
  ])
  live.close()
})

test('refuses a relay hello of the wrong credential kind', async () => {
  arrange()
  const f = fixture({ kind: 'invite' })
  await rejectsWith(connect(paired, f.options()), 'relay_refused')
  assert.equal(f.steps(), 1)
  assert.equal(f.closes(), 1)
})

test('relay hello 4401 is relay_refused: the credential is bad', async () => {
  arrange()
  const f = fixture({ helloCode: 4401 })
  await assert.rejects(connect(paired, f.options()), error => error instanceof ReconnectError
    && error.code === 'relay_refused' && error.detail === '4401')
  assert.equal(f.closes(), 1)
})

for (const code of [4404, 4408, 4409, 4429, 4503]) {
  test(`relay hello ${code} is host_offline with the code in detail, never relay_refused`, async () => {
    arrange()
    const f = fixture({ helloCode: code })
    await assert.rejects(connect(paired, f.options()), error => error instanceof ReconnectError
      && error.code === 'host_offline' && error.detail === String(code))
    assert.equal(f.closes(), 1)
  })
}

test('a relay that hangs up after relay-auth is a closed error', async () => {
  arrange()
  const f = fixture({ hello: 'hangup' })
  await rejectsWith(connect(paired, f.options()), 'closed')
  assert.equal(f.closes(), 1)
})

// The pin check through the real connect and hostInfoPage: a host that answers wrongly is refused for good,
// a link that fails is retried.
const sessionRecord = { conn: ALIAS, state: 'activated', host: dial, head: { counter: 3, digest: 'ab'.repeat(32) } }
const sessionOutcome = async respond => {
  arrange()
  const f = fixture({ respond })
  const outcome = await reconnectSession(sessionRecord, f.options())
  assert.equal(f.closes(), 1)
  return outcome
}

test('pin check, real connection: a host error other than invalid is MalformedReply, not a retry', async () => {
  for (const error of ['unauthorized', 'busy', 'not_found']) {
    assert.deepEqual(await sessionOutcome(() => [{ error }]), { kind: 'trust_list_changed', code: 'MalformedReply' })
  }
})

test('pin check, real connection: a host.info reply that fails its schema is MalformedReply', async () => {
  for (const reply of [{ records: [] }, { head: { counter: 3, digest: 'nothex' } }, 'garbage']) {
    assert.deepEqual(await sessionOutcome(() => [result(reply)]), { kind: 'trust_list_changed', code: 'MalformedReply' })
  }
})

test('pin check, real connection: a reply that never comes is a transient retry', async () => {
  const outcome = await sessionOutcome(() => [])
  assert.deepEqual([outcome.kind, outcome.why, outcome.error?.code], ['retry', 'transient', 'timeout'])
})

test('pin check, real connection: the link dropping mid-check is a transient retry', async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const pending = reconnectSession(sessionRecord, f.options({ requestTimeoutMs: 1000 }))
  await pause(60)
  f.hangup(1006)
  const outcome = await pending
  assert.deepEqual([outcome.kind, outcome.why, outcome.error?.code], ['retry', 'transient', 'closed'])
})

test('a proof the host refuses is proof_refused and closes the socket', async () => {
  arrange()
  const f = fixture({ trust: strangerKey })
  await rejectsWith(connect(paired, f.options()), 'proof_refused')
  assert.equal(f.closes(), 1)
})

test('a malformed authentication reply is a protocol violation', async () => {
  arrange()
  const f = fixture({ authReply: result({ status: 'pending' }) })
  await rejectsWith(connect(paired, f.options()), 'protocol')
  assert.equal(f.closes(), 1)
})

test('repair_needed without host data or without a resume token, with no dial', async () => {
  arrange()
  const f = fixture()
  await rejectsWith(connect({ conn: ALIAS, approve: paired.approve, state: 'activated' }, f.options()), 'repair_needed')
  secrets.clear()
  await rejectsWith(connect(paired, f.options()), 'repair_needed')
  secrets.set(`gentle-resume-${ALIAS}`, 'short')
  await rejectsWith(connect(paired, f.options()), 'repair_needed')
  assert.equal(f.dials(), 0)
})

test('a close during a request rejects it, fires onClose once and fails later requests', async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const reasons = []
  const live = await connect(paired, f.options({ requestTimeoutMs: 1000, onClose: reason => reasons.push(reason) }))
  const pending = live.sessionList()
  const queued = live.hostInfo()
  await pause(10)
  f.hangup(1006)
  await rejectsWith(pending, 'closed')
  await rejectsWith(queued, 'closed')
  await rejectsWith(live.hostInfo(), 'closed')
  assert.equal(reasons.length, 1)
  assert.equal(reasons[0].code, 'closed')
  assert.equal(f.closes(), 1)
})

test('a reply that never comes times out the request and ends the connection', async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const reasons = []
  const live = await connect(paired, f.options({ onClose: reason => reasons.push(reason.code) }))
  await rejectsWith(live.sessionList(), 'timeout')
  assert.deepEqual(reasons, ['timeout'])
  assert.equal(f.closes(), 1)
})

test('pushes interleaved with replies, and idle pushes, reach onPush while requests run one at a time', async () => {
  arrange()
  const p = n => ({ event: 'session.event', session_id: 's', epoch: 'e', revision: n, payload: null, truncated: true })
  const f = fixture({ respond: request => request.method === 'host.info'
    ? [p(1), result(info), p(2)] : [p(3), { event: 'keepalive' }, result({ sessions: [] }), p(4)] })
  const pushes = []
  const live = await connect(paired, f.options({ onPush: frame => pushes.push(frame.revision ?? frame.event) }))
  f.push(p(0))
  await pause(10)
  const [a, b] = await Promise.all([live.hostInfo(), live.sessionList()])
  assert.deepEqual(a.versions, info.versions)
  assert.deepEqual(b.sessions, [])
  await pause(20)
  assert.deepEqual(pushes, [0, 1, 2, 3, 'keepalive', 4])
  assert.deepEqual(f.requests.map(request => request.method), ['host.info', 'session.list'])
  live.close()
})

test('a host error is typed and leaves the connection usable; an invalid reply ends it', async () => {
  arrange()
  const f = fixture({ respond: (_request, index) => [index === 0 ? { error: 'not_found' } : result({ subscribed: false })] })
  const reasons = []
  const live = await connect(paired, f.options({ onClose: reason => reasons.push(reason.code) }))
  await assert.rejects(live.subscribe('gone'), error => error.code === 'host_error' && error.detail === 'not_found')
  await rejectsWith(live.subscribe('s'), 'protocol')
  assert.deepEqual(reasons, ['protocol'])
})

test('a reply with no request in flight is a protocol violation', async () => {
  arrange()
  const f = fixture()
  const reasons = []
  await connect(paired, f.options({ onClose: reason => reasons.push(reason.code) }))
  f.push(result(info))
  await pause(20)
  assert.deepEqual(reasons, ['protocol'])
  assert.equal(f.closes(), 1)
})

test('a second connect shares no state with the first', async () => {
  arrange()
  const first = fixture({ respond: () => [result(info)] }), second = fixture({ respond: () => [result(info)] })
  const seen = { first: [], second: [] }
  const a = await connect(paired, first.options({ onPush: frame => seen.first.push(frame.event) }))
  const b = await connect(paired, second.options({ onPush: frame => seen.second.push(frame.event) }))
  assert.notEqual(first.hash(), second.hash())
  first.push({ event: 'only-first' })
  await pause(10)
  assert.deepEqual(seen, { first: ['only-first'], second: [] })
  a.close()
  assert.equal(second.closes(), 0)
  assert.equal((await b.hostInfo()).head.counter, 3)
  b.close()
})

test('the paired record round-trips its host data; a legacy record has none; malformed host data is rejected', async () => {
  journal.clear()
  const save = records => journal.set('gentle-pairing-paired', JSON.stringify({ v: 1, records }))
  save([paired])
  assert.deepEqual(await loadRecords(), [paired])
  const { host, ...legacy } = paired
  save([legacy])
  assert.deepEqual(await loadRecords(), [legacy])
  for (const bad of [{ ...dial, cellUrl: 'http://cell.example' }, { ...dial, relayHostId: 'a/b' }, { ...dial, hostKeyB64: 'short' },
    { ...dial, extra: 1 }, { cellUrl: dial.cellUrl }, { ...dial, cellUrl: 'https://cell.example/' },
    { ...dial, cellUrl: 'https://cell.example/path' }, { ...dial, relayHostId: 'abcdefghijklmnopq' }]) {
    journal.clear()
    save([{ ...paired, host: bad }])
    // Quarantine keeps every alias as an unconfirmed record, with no host data.
    assert.deepEqual(await loadRecords(), [
      { conn: ALIAS, state: 'unconfirmed' }, { approve: paired.approve, state: 'unconfirmed' },
    ], JSON.stringify(bad))
    assert.ok(journal.get('gentle-pairing-paired.quarantine')?.includes(ALIAS))
  }
})

test('host data that fails the loader schema is left out, so the record stays and earlier ones load intact', async () => {
  journal.clear()
  assert.deepEqual(validHost(dial), dial)
  const earlier = { conn: 'gr-conn-' + '3'.repeat(32), approve: 'gr-approve-' + '4'.repeat(32), state: 'activated', host: dial }
  for (const bad of [{ ...dial, cellUrl: 'http://cell.example' }, { ...dial, cellUrl: 'https://cell.example/x' },
    { ...dial, relayHostId: 'short' }, { ...dial, extra: 1 }, undefined, 'not an object']) {
    assert.equal(validHost(bad), undefined, JSON.stringify(bad))
    // The record keep() writes: no host, so the whole marker still parses.
    const { host, ...activated } = paired
    journal.set('gentle-pairing-paired', JSON.stringify({ v: 1, records: [earlier, { ...activated, ...(validHost(bad) && { host: validHost(bad) }) }] }))
    assert.deepEqual(await loadRecords(), [earlier, activated])
    assert.equal(journal.has('gentle-pairing-paired.quarantine'), false)
  }
})

test('a signer that rejects is key_unavailable', async () => {
  arrange()
  const original = globalThis.reconnectKeys.signConnection
  globalThis.reconnectKeys.signConnection = async () => { throw { code: 'ERR_FAILED' } }
  try {
    const f = fixture()
    await rejectsWith(connect(paired, f.options()), 'key_unavailable')
    assert.equal(f.closes(), 1)
  } finally { globalThis.reconnectKeys.signConnection = original }
})

test('a signer that hangs ends the connection with timeout at the handshake deadline', { timeout: 2000 }, async () => {
  arrange()
  const original = globalThis.reconnectKeys.signConnection
  globalThis.reconnectKeys.signConnection = () => new Promise(() => {})
  try {
    const f = fixture()
    await rejectsWith(connect(paired, f.options({ handshakeTimeoutMs: 60 })), 'timeout')
    assert.equal(f.closes(), 1)
  } finally { globalThis.reconnectKeys.signConnection = original }
})

test('a silent relay is a handshake timeout', { timeout: 2000 }, async () => {
  arrange()
  const f = fixture({ hello: 'silent' })
  await rejectsWith(connect(paired, f.options({ handshakeTimeoutMs: 40 })), 'timeout')
  assert.equal(f.closes(), 1)
})

const idle = { idleProbeMs: 30, probeTimeoutMs: 40 }

test('a half-open socket that goes silent is probed and ends with timeout', { timeout: 2000 }, async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const reasons = []
  const live = await connect(paired, f.options({ ...idle, onClose: reason => reasons.push(reason.code) }))
  await pause(150)
  assert.deepEqual(f.requests, [{ method: 'host.info' }])
  assert.deepEqual(reasons, ['timeout'])
  assert.equal(f.closes(), 1)
  await rejectsWith(live.sessionList(), 'timeout')
})

test('keepalives from the host keep the connection from being probed', { timeout: 2000 }, async () => {
  arrange()
  const f = fixture()
  const reasons = []
  const live = await connect(paired, f.options({ ...idle, onClose: reason => reasons.push(reason.code) }))
  for (let i = 0; i < 12; i++) { f.push({ event: 'keepalive' }); await pause(10) }
  assert.deepEqual(f.requests, [])
  assert.deepEqual(reasons, [])
  live.close()
})

test('a probe reply is swallowed, the connection stays up and queued requests run in order', { timeout: 2000 }, async () => {
  arrange()
  const f = fixture({ respond: request => [request.method === 'session.list' ? result({ sessions: [] }) : result(info)] })
  const pushes = [], reasons = []
  const live = await connect(paired, f.options({ ...idle, onPush: frame => pushes.push(frame), onClose: reason => reasons.push(reason.code) }))
  await pause(45) // the probe is sent at 30 ms and its reply is still on the way
  assert.deepEqual(f.requests.map(request => request.method), ['host.info'])
  const [list, head] = await Promise.all([live.sessionList(), live.hostInfo()])
  assert.deepEqual(list.sessions, [])
  assert.equal(head.head.counter, 3)
  assert.deepEqual(f.requests.map(request => request.method).slice(0, 3), ['host.info', 'session.list', 'host.info'])
  assert.deepEqual(pushes, [])
  assert.deepEqual(reasons, [])
  assert.equal(f.closes(), 0)
  live.close()
})

// A push frame of exactly `total` serialized bytes, as the host measures it (the whole frame).
const sizedPush = (total, revision = 1) => {
  const frame = { event: 'session.event', session_id: 's', epoch: 'e', revision, payload: { kind: 'x', data: { blob: '' } } }
  frame.payload.data.blob = 'a'.repeat(total - JSON.stringify(frame).length)
  assert.equal(JSON.stringify(frame).length, total)
  return frame
}
const MAX_EVENT_BYTES = 1 << 20

test('a push of exactly the host maximum (MAX_EVENT_BYTES) is delivered intact', async () => {
  arrange()
  const big = sizedPush(MAX_EVENT_BYTES)
  const f = fixture({ respond: () => [big, result(info)] })
  const pushes = [], reasons = []
  const live = await connect(paired, f.options({ requestTimeoutMs: 2000, onPush: frame => pushes.push(frame), onClose: reason => reasons.push(reason.code) }))
  assert.equal((await live.hostInfo()).head.counter, 3)
  assert.deepEqual(pushes, [big])
  assert.deepEqual(reasons, [])
  live.close()
})

test('a frame over the reconnect cap closes with protocol', async () => {
  arrange()
  const f = fixture({ respond: () => [sizedPush(MAX_EVENT_BYTES + 1), result(info)] })
  const reasons = []
  const live = await connect(paired, f.options({ requestTimeoutMs: 2000, onClose: reason => reasons.push(reason.code) }))
  await rejectsWith(live.hostInfo(), 'protocol')
  assert.deepEqual(reasons, ['protocol'])
  assert.equal(f.closes(), 1)
})

test('the host\'s full queue of large frames in one tick fits; a byte overflow closes with protocol', async () => {
  arrange()
  // One frame goes to the waiting reader, nine queue (9 x 1_048_658 bytes), then the reply: inside the budget.
  const fits = fixture({ burst: true, respond: () => [...Array.from({ length: 10 }, (_, i) => sizedPush(MAX_EVENT_BYTES, i + 1)), result(info)] })
  const pushes = []
  const live = await connect(paired, fits.options({ requestTimeoutMs: 5000, onPush: frame => pushes.push(frame.revision) }))
  assert.equal((await live.hostInfo()).head.counter, 3)
  assert.deepEqual(pushes, Array.from({ length: 10 }, (_, i) => i + 1))
  live.close()
  // Twelve is well past 8 MiB + 1 MiB of queued bytes, though far under the frame count.
  const over = fixture({ burst: true, respond: () => [...Array.from({ length: 12 }, (_, i) => sizedPush(MAX_EVENT_BYTES, i + 1)), result(info)] })
  const reasons = []
  const doomed = await connect(paired, over.options({ requestTimeoutMs: 5000, onClose: reason => reasons.push(reason.code) }))
  await rejectsWith(doomed.hostInfo(), 'protocol')
  assert.deepEqual(reasons, ['protocol'])
  assert.equal(over.closes(), 1)
})

test('pushes cannot extend a probe: it ends the link at its own reply deadline', { timeout: 3000 }, async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  let closedAt = 0
  const reasons = []
  const live = await connect(paired, f.options({
    idleProbeMs: 50, probeTimeoutMs: 80, onClose: reason => { reasons.push(reason.code); closedAt = Date.now() },
  }))
  while (f.requests.length === 0) await pause(5) // the probe is out and will never be answered
  const probedAt = Date.now()
  // Pushes arrive twice per probe deadline; each proves the link is alive but is not the reply.
  while (!closedAt && Date.now() - probedAt < 1000) { f.push({ event: 'keepalive' }); await pause(40) }
  assert.deepEqual(reasons, ['timeout'])
  assert.ok(closedAt - probedAt < 200, `ended ${closedAt - probedAt} ms after the probe`)
  assert.equal(f.closes(), 1)
  await rejectsWith(live.sessionList(), 'timeout')
})

test('a request queued behind a hung probe rejects at its own deadline and leaves the link up', { timeout: 3000 }, async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const reasons = []
  const live = await connect(paired, f.options({
    idleProbeMs: 30, probeTimeoutMs: 1000, requestTimeoutMs: 60, onClose: reason => reasons.push(reason.code),
  }))
  while (f.requests.length === 0) await pause(5)
  const calledAt = Date.now()
  await rejectsWith(live.sessionList(), 'timeout')
  const waited = Date.now() - calledAt
  assert.ok(waited >= 55 && waited < 300, `rejected after ${waited} ms`)
  assert.deepEqual(reasons, [])
  assert.equal(f.closes(), 0)
  assert.deepEqual(f.requests.map(request => request.method), ['host.info'], 'the expired request was never sent')
  live.close()
})

test('an abort signal ends a dial that is still in its handshake and closes its socket', { timeout: 3000 }, async () => {
  arrange()
  const f = fixture({ hello: 'silent' })
  const abort = new AbortController()
  const dialling = connect(paired, f.options({ handshakeTimeoutMs: 2500, signal: abort.signal }))
  await pause(30)
  abort.abort()
  await rejectsWith(dialling, 'closed')
  assert.equal(f.closes(), 1)
})

test('a signal that is already aborted ends the dial without leaving a socket open', { timeout: 3000 }, async () => {
  arrange()
  const f = fixture({ hello: 'silent' })
  const abort = new AbortController()
  abort.abort()
  await rejectsWith(connect(paired, f.options({ handshakeTimeoutMs: 2500, signal: abort.signal })), 'closed')
  assert.ok(f.closes() <= 1)
})

test('locked: with the JS timers frozen, native ticks alone probe a silent link and end it with timeout', { timeout: 3000 }, async () => {
  arrange()
  const f = fixture({ respond: () => [] })
  const reasons = []
  // The idle and probe delays are unique, so only those two JS timers are swallowed: the phone locked.
  const real = globalThis.setTimeout
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 31 || ms === 41 ? 0 : real(fn, ms, ...rest))
  try {
    const live = await connect(paired, f.options({ idleProbeMs: 31, probeTimeoutMs: 41, onClose: reason => reasons.push(reason.code) }))
    await pause(60)
    emitNativeTick()
    await pause(10)
    assert.equal(f.requests.length, 1, 'the idle probe was sent')
    assert.deepEqual(reasons, [])
    await pause(60)
    emitNativeTick()
    await pause(10)
    assert.deepEqual(reasons, ['timeout'])
    assert.equal(f.closes(), 1)
    await rejectsWith(live.sessionList(), 'timeout')
  } finally { globalThis.setTimeout = real }
})
