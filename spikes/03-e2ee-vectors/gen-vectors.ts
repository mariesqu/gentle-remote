// Golden-vector generator. Imports the REAL pinned Orca modules (no reimplementation).
// Run: pnpm gen   (tsx, tsconfig.json maps tweetnacl/@noble to ./node_modules)
import { createHash, createHmac, hkdfSync, createPrivateKey, createPublicKey, diffieHellman } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import nacl from 'tweetnacl'

const U = '../.upstream/orca/'
const E = U + 'src/shared/remote-runtime/e2ee/'
const { encodeMobileE2EEV2Transcript, validateMobileE2EEV2Handshake } = await import(E + 'mobile-e2ee-v2-contract.ts')
const { deriveMobileE2EEV2KeySchedule } = await import(E + 'node/mobile-e2ee-v2-node-key-schedule.ts')
const { derivePairedE2EEV2KeySchedule } = await import(E + 'paired-e2ee-v2-key-schedule.ts')
const { sealMobileE2EEV2Frame, openMobileE2EEV2Frame } = await import(E + 'mobile-e2ee-v2-framing.ts')
const { deriveSharedKey } = await import(E + 'node/e2ee-crypto.ts')
const { createMobileE2EEV2Fixture, MOBILE_E2EE_V2_VECTOR } = await import(E + 'mobile-e2ee-v2-fixtures.ts')
const { NODE_PAIRED_E2EE_PRIMITIVES } = await import(E + 'node/paired-e2ee-node-primitives.ts')
const { PairedE2EEV2ClientSession } = await import(E + 'paired-e2ee-v2-client-session.ts')
const { encodeDeviceProofMessage, verifyDeviceProof } = await import(U + 'src/shared/remote-runtime/pairing/device-key-proof.ts')
const { DesktopMobileE2EEV2Session } = await import(U + 'src/main/runtime/rpc/mobile/e2ee/mobile-e2ee-v2-desktop-session.ts')
const HP = await import(U + 'cloud/packages/relay-contract/src/host-proof-transcript.ts')
const { answerRelayHostChallenge } = await import(U + 'src/main/runtime/mobile-cloud-relay/control-channel/relay-host-proof.ts')
const { deriveRelayHostId } = await import(U + 'src/main/runtime/mobile-cloud-relay/director/relay-http-client.ts')

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64')
const seq = (start: number, n = 32) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff)
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0
const assert = (c: unknown, m: string) => { if (!c) throw new Error('ASSERT FAILED: ' + m) }
const utf8 = (s: string) => new TextEncoder().encode(s)

// ---------- fixed inputs ----------
const hostKp = nacl.box.keyPair.fromSecretKey(seq(0x10))      // static host X25519 (NaCl box) key
const clientKp = nacl.box.keyPair.fromSecretKey(seq(0x40))    // ephemeral client X25519 key
const clientNonce = seq(0x70)
const desktopNonce = seq(0x90)
const relayHostId = deriveRelayHostId(hostKp.publicKey)       // real derivation: b64url(sha256(hostPub))[:16]
assert(relayHostId === createHash('sha256').update(hostKp.publicKey).digest('base64url').slice(0, 16), 'relayHostId')

// ---------- shared key: what deriveSharedKey is ----------
const sharedUp = deriveSharedKey(clientKp.secretKey, hostKp.publicKey)
const sharedUpHost = deriveSharedKey(hostKp.secretKey, clientKp.publicKey)
assert(eq(sharedUp, sharedUpHost), 'DH symmetric')
// raw X25519 via node:crypto
const x25519Raw = (sk: Uint8Array, pk: Uint8Array) => {
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), Buffer.from(sk)])
  const spki = Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Buffer.from(pk)])
  return new Uint8Array(diffieHellman({ privateKey: createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }), publicKey: createPublicKey({ key: spki, format: 'der', type: 'spki' }) }))
}
const rawX = x25519Raw(clientKp.secretKey, hostKp.publicKey)
assert(eq(rawX, nacl.scalarMult(clientKp.secretKey, hostKp.publicKey)), 'node x25519 == nacl.scalarMult')
assert(!eq(rawX, sharedUp), 'deriveSharedKey is NOT raw X25519')
// HSalsa20(rawX, 16 zero bytes, sigma "expand 32-byte k") == nacl.box.before
const sigma = utf8('expand 32-byte k')
const hs = new Uint8Array(32)
;(nacl as any).lowlevel.crypto_core_hsalsa20(hs, new Uint8Array(16), rawX, sigma)
assert(eq(hs, sharedUp), 'deriveSharedKey == HSalsa20(X25519)')

// ---------- handshake cases ----------
type Transport = 'relay' | 'direct'
function buildCase(transport: Transport) {
  const context: any = { protocol: 'orca-mobile-e2ee', initiator: 'mobile', responder: 'desktop', transport, ...(transport === 'relay' ? { relayHostId } : {}) }
  const hello = { type: 'e2ee_hello', v: 2, clientPublicKeyB64: b64(clientKp.publicKey), clientNonceB64: b64(clientNonce), capabilities: { framing: [2], payloadKinds: ['text', 'binary'] }, context }
  const ready = { type: 'e2ee_ready', v: 2, desktopPublicKeyB64: b64(hostKp.publicKey), clientNonceB64: b64(clientNonce), desktopNonceB64: b64(desktopNonce), selection: { framing: 2, payloadKinds: ['text', 'binary'] }, context }
  const hs_ = validateMobileE2EEV2Handshake(hello, ready)
  assert(hs_, 'handshake validates')
  const transcript: Uint8Array = encodeMobileE2EEV2Transcript(hs_)
  const schedArgs = { sharedSecret: sharedUp, transcript, clientNonce, desktopNonce }
  const sNode = deriveMobileE2EEV2KeySchedule(schedArgs)      // desktop/CLI path (node:crypto)
  const sNoble = derivePairedE2EEV2KeySchedule(schedArgs)     // mobile/web path (@noble)
  for (const k of ['mobileToDesktopKey', 'desktopToMobileKey', 'sessionId', 'transcriptHash'] as const) assert(eq(sNode[k], sNoble[k]), `node==noble ${k}`)
  // manual salt/info for the README
  const saltLabel = utf8('orca-mobile-e2ee/v2/salt\0'), infoLabel = utf8('orca-mobile-e2ee/v2/session\0')
  const salt = createHash('sha256').update(Buffer.concat([saltLabel, clientNonce, desktopNonce])).digest()
  const info = Buffer.concat([infoLabel, Buffer.from(sNode.transcriptHash)])
  const okm = Buffer.from(
    hkdfSync('sha256', sharedUp, salt, info, 96)
  )
  assert(hex(okm) === hex(Buffer.concat([sNode.mobileToDesktopKey, sNode.desktopToMobileKey, sNode.sessionId])), 'okm split')

  // frames: 3 per direction, mixed kinds
  const plan = [
    { counter: 0n, kind: 'text', payload: utf8('e2ee-auth') },
    { counter: 1n, kind: 'binary', payload: Uint8Array.from([0, 1, 2, 3, 0xfe, 0xff]) },
    { counter: 2n, kind: 'text', payload: utf8('{"id":"1","method":"status.get","params":{}}') }
  ] as const
  const frames: any[] = []
  for (const direction of ['mobile-to-desktop', 'desktop-to-mobile'] as const) {
    const key = direction === 'mobile-to-desktop' ? sNode.mobileToDesktopKey : sNode.desktopToMobileKey
    for (const p of plan) {
      const frame: Uint8Array = sealMobileE2EEV2Frame({ payload: p.payload, key, sessionId: sNode.sessionId, direction, payloadKind: p.kind, counter: p.counter })
      const back = openMobileE2EEV2Frame({ frame, key, sessionId: sNode.sessionId, direction, payloadKind: p.kind, expectedCounter: p.counter })
      assert(back && eq(back, p.payload), 'roundtrip')
      const header = Buffer.concat([Buffer.from(sNode.sessionId), Buffer.from([direction === 'mobile-to-desktop' ? 0 : 1, p.kind === 'text' ? 0 : 1]), Buffer.alloc(8)])
      header.writeBigUInt64BE(p.counter, 34)
      frames.push({
        direction, counter: Number(p.counter), payloadKind: p.kind,
        payloadHex: hex(p.payload), keyHex: hex(key),
        nonceHex: hex(frame.subarray(0, 24)),
        plaintextHeaderHex: hex(header),                       // sessionId||dir||kind||ctr_u64be (42 bytes)
        secretboxPlaintextHex: hex(Buffer.concat([header, p.payload])),
        macHex: hex(frame.subarray(24, 40)),
        ciphertextHex: hex(frame.subarray(40)),
        frameHex: hex(frame),                                  // nonce(24) || secretbox(mac16||ct)
        ...(p.kind === 'text' ? { wireTextBase64: b64(frame) } : {})
      })
    }
  }
  // rejections (open must return null) — receiver of mobile-to-desktop, expecting counter 1
  const f0 = Buffer.from(frames.find((f) => f.direction === 'mobile-to-desktop' && f.counter === 0).frameHex, 'hex')
  const f1 = Buffer.from(frames.find((f) => f.direction === 'mobile-to-desktop' && f.counter === 1).frameHex, 'hex')
  const f2 = Buffer.from(frames.find((f) => f.direction === 'mobile-to-desktop' && f.counter === 2).frameHex, 'hex')
  const d1 = Buffer.from(frames.find((f) => f.direction === 'desktop-to-mobile' && f.counter === 1).frameHex, 'hex')
  const tamper = Buffer.from(f1); tamper[tamper.length - 1] ^= 1
  const open = (frame: Uint8Array, o: any = {}) => openMobileE2EEV2Frame({ frame, key: sNode.mobileToDesktopKey, sessionId: sNode.sessionId, direction: 'mobile-to-desktop', payloadKind: 'binary', expectedCounter: 1n, ...o })
  assert(open(f1), 'f1 accepted at 1')
  const rejections = [
    { name: 'out-of-order: counter-2 frame while expecting 1 (gap)', frameHex: hex(f2), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'text', result: open(f2, { payloadKind: 'text' }) },
    { name: 'replay: counter-0 frame while expecting 1', frameHex: hex(f0), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'text', result: open(f0, { payloadKind: 'text' }) },
    { name: 'counter-1 frame while expecting 2 (early)', frameHex: hex(f1), expectedCounter: 2, direction: 'mobile-to-desktop', payloadKind: 'binary', result: open(f1, { expectedCounter: 2n }) },
    { name: 'reflection: desktop-to-mobile counter-1 frame opened as mobile-to-desktop', frameHex: hex(d1), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'binary', result: open(d1) },
    { name: 'kind confusion: binary frame opened as text', frameHex: hex(f1), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'text', result: open(f1, { payloadKind: 'text' }) },
    { name: 'tampered last byte', frameHex: hex(tamper), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'binary', result: open(tamper) },
    { name: 'truncated below nonce+mac+header (81 bytes)', frameHex: hex(f1.subarray(0, 81)), expectedCounter: 1, direction: 'mobile-to-desktop', payloadKind: 'binary', result: open(f1.subarray(0, 81)) }
  ].map(({ result, ...r }) => { assert(result === null, 'must reject: ' + r.name); return { ...r, expected: 'reject' } })

  // Drive the REAL client + desktop session classes with the same fixed inputs and compare byte for byte.
  const client = PairedE2EEV2ClientSession.create({ primitives: NODE_PAIRED_E2EE_PRIMITIVES, desktopPublicKeyB64: b64(hostKp.publicKey), transport, relayHostId: transport === 'relay' ? relayHostId : undefined, clientNonce, clientKeyPair: clientKp })
  assert(JSON.stringify(client.hello) === JSON.stringify(hello), 'client hello matches')
  const desktop = DesktopMobileE2EEV2Session.create({ hello: client.hello, serverSecretKey: hostKp.secretKey, expectedContext: transport === 'relay' ? { transport, relayHostId } : { transport }, randomBytes: () => desktopNonce })
  assert(desktop, 'desktop session')
  assert(JSON.stringify(desktop.ready) === JSON.stringify(ready), 'desktop ready matches')
  assert(client.acceptReady(desktop.ready), 'client accepts ready')
  assert(client.transcriptHashB64 === b64(sNode.transcriptHash) && desktop.transcriptHashB64 === client.transcriptHashB64, 'transcript hash agrees')
  const c0 = client.sealText('e2ee-auth'); assert(c0 === frames[0].wireTextBase64, 'real client frame c2d#0 == vector')
  assert(desktop.openText(c0) === 'e2ee-auth', 'desktop opens client frame')
  const c1 = client.sealBinary(plan[1].payload); assert(hex(c1) === frames[1].frameHex, 'real client c2d#1')
  assert(hex(desktop.openBinary(c1)!) === hex(plan[1].payload), 'desktop opens binary')
  const d0 = desktop.sealText('e2ee-auth'); assert(d0 === frames[3].wireTextBase64, 'real desktop frame d2c#0 == vector')
  assert(client.openText(d0) === 'e2ee-auth', 'client opens desktop frame')

  return {
    description: `v2 handshake + key schedule + frames, transport=${transport}`,
    inputs: {
      hostSecretKeyHex: hex(hostKp.secretKey), hostPublicKeyHex: hex(hostKp.publicKey),
      clientSecretKeyHex: hex(clientKp.secretKey), clientPublicKeyHex: hex(clientKp.publicKey),
      clientNonceHex: hex(clientNonce), desktopNonceHex: hex(desktopNonce),
      relayHostId: transport === 'relay' ? relayHostId : null
    },
    messages: { hello, ready, helloJson: JSON.stringify(hello), readyJson: JSON.stringify(ready) },
    sharedSecret: {
      note: 'deriveSharedKey = nacl.box.before = HSalsa20(X25519(sk,pk), 16 zero bytes, "expand 32-byte k"); NOT raw X25519',
      x25519RawHex: hex(rawX), hsalsa20OfRawHex: hex(hs), deriveSharedKeyHex: hex(sharedUp)
    },
    transcript: { hex: hex(transcript), length: transcript.length, sha256Hex: hex(sNode.transcriptHash), sha256Base64: b64(sNode.transcriptHash) },
    keySchedule: {
      saltLabelHex: hex(saltLabel), infoLabelHex: hex(infoLabel),
      saltHex: hex(salt), infoHex: hex(info), ikmHex: hex(sharedUp),
      okm96Hex: hex(okm),
      mobileToDesktopKeyHex: hex(sNode.mobileToDesktopKey), desktopToMobileKeyHex: hex(sNode.desktopToMobileKey), sessionIdHex: hex(sNode.sessionId)
    },
    frames, rejections
  }
}

const relayCase = buildCase('relay')
const directCase = buildCase('direct')

// ---------- cross-check with upstream's own fixture ----------
{
  const { hello, ready, sharedSecret } = createMobileE2EEV2Fixture()
  const h = validateMobileE2EEV2Handshake(hello, ready)!
  const t = encodeMobileE2EEV2Transcript(h)
  const s = deriveMobileE2EEV2KeySchedule({ sharedSecret, transcript: t, clientNonce: h.clientNonce, desktopNonce: h.desktopNonce })
  assert(t.length === MOBILE_E2EE_V2_VECTOR.transcriptLength, 'upstream fixture transcript length')
  assert(hex(s.transcriptHash) === MOBILE_E2EE_V2_VECTOR.transcriptHashHex, 'upstream transcript hash')
  assert(hex(s.mobileToDesktopKey) === MOBILE_E2EE_V2_VECTOR.mobileToDesktopKeyHex, 'upstream m2d')
  assert(hex(s.desktopToMobileKey) === MOBILE_E2EE_V2_VECTOR.desktopToMobileKeyHex, 'upstream d2m')
  assert(hex(s.sessionId) === MOBILE_E2EE_V2_VECTOR.sessionIdHex, 'upstream sid')
  const fx = { hello, ready, sharedSecretHex: hex(sharedSecret), transcriptHex: hex(t), ...MOBILE_E2EE_V2_VECTOR }
  const f0 = sealMobileE2EEV2Frame({ payload: utf8('e2ee-auth'), key: new Uint8Array(32).fill(7), sessionId: new Uint8Array(32).fill(8), direction: 'mobile-to-desktop', payloadKind: 'text', counter: 0n })
  assert(hex(f0.subarray(0, 24)) === '080808080808080808080808020000000000000000000000', 'upstream framing test nonce')
  ;(globalThis as any).__fx = { upstreamFixture: fx, upstreamFramingTest: { keyHex: hex(new Uint8Array(32).fill(7)), sessionIdHex: hex(new Uint8Array(32).fill(8)), payload: 'e2ee-auth', frameHex: hex(f0) } }
}

// ---------- device-key proofs ----------
const devKp = nacl.sign.keyPair.fromSeed(seq(0xa0))
const th = relayCase.transcript.sha256Hex
const proofs = (['auth', 'redeem', 'register', 'share-send'] as const).map((purpose) => {
  const msg: Uint8Array = encodeDeviceProofMessage(purpose, Buffer.from(th, 'hex'))
  const sig = nacl.sign.detached(msg, devKp.secretKey)
  assert(verifyDeviceProof({ devicePublicKeyB64: b64(devKp.publicKey), deviceProofB64: b64(sig), purpose, transcriptHashB64: b64(Buffer.from(th, 'hex')) }), 'verify ' + purpose)
  const other = purpose === 'auth' ? 'register' : 'auth'
  assert(!verifyDeviceProof({ devicePublicKeyB64: b64(devKp.publicKey), deviceProofB64: b64(sig), purpose: other, transcriptHashB64: b64(Buffer.from(th, 'hex')) }), 'cross-purpose must fail')
  return { purpose, messageHex: hex(msg), messageUtf8Prefix: `orca-device-proof/v1\\0${purpose}\\0`, signatureHex: hex(sig), signatureBase64: b64(sig) }
})
// determinism check of Ed25519
assert(hex(nacl.sign.detached(Buffer.from(proofs[0].messageHex, 'hex'), devKp.secretKey)) === proofs[0].signatureHex, 'ed25519 deterministic')
const deviceProofs = {
  description: 'orca-device-proof/v1 Ed25519 detached signatures over domain||0||purpose||0||transcriptHash(32). transcriptHash = relay case v2 transcript SHA-256.',
  inputs: { deviceSeedHex: hex(seq(0xa0)), devicePublicKeyHex: hex(devKp.publicKey), deviceSecretKey64Hex: hex(devKp.secretKey), transcriptHashHex: th, transcriptHashBase64: b64(Buffer.from(th, 'hex')) },
  proofs
}

// ---------- relay host-proof ----------
function hostProofCase(previousGeneration: number | undefined, resume: boolean) {
  const relayEph = nacl.box.keyPair.fromSecretKey(seq(0xc0))
  const challengeNonce = seq(0xe0, 24)
  const challengeSecret = seq(0x20)
  const input = {
    relayOrigin: 'https://relay.example.test',
    relayEphemeralPublicKey: relayEph.publicKey, challengeNonce, challengeId: '00000000-0000-4000-8000-000000000001',
    issuedAt: 1_700_000_000_000, expiresAt: 1_700_000_010_000,
    userId: 'user-1', profileId: 'profile-1', organizationId: 'org-1', relayHostId,
    hostPublicKey: hostKp.publicKey, assignmentEpoch: 7, previousGeneration, resumeRequested: resume
  }
  const transcript: Uint8Array = HP.buildHostProofTranscript(input)
  const plaintext: Uint8Array = HP.buildHostChallengePlaintext(transcript, challengeSecret)
  const ciphertext = nacl.box(plaintext, challengeNonce, hostKp.publicKey, relayEph.secretKey)
  const macInput: Uint8Array = HP.buildHostProofMacInput(transcript)
  const expected = createHmac('sha256', challengeSecret).update(macInput).digest()   // relay side (host-session-registry.ts:1673)
  // Host side, REAL upstream code path:
  const proofB64 = answerRelayHostChallenge(
    { challengeId: input.challengeId, relayEphemeralPublicKeyB64: b64(relayEph.publicKey), nonceB64: b64(challengeNonce), ciphertextB64: b64(ciphertext), expiresAt: input.expiresAt },
    { relayOrigin: input.relayOrigin, userId: input.userId, profileId: input.profileId, organizationId: input.organizationId, relayHostId, hostPublicKey: hostKp.publicKey, hostSecretKey: hostKp.secretKey, assignmentEpoch: 7, previousGeneration, resumeRequested: resume, now: () => 1_700_000_001_000 }
  )
  assert(proofB64 === b64(expected), 'host proof == relay expected HMAC')
  // negative: wrong host key cannot open the box
  const bad = answerRelayHostChallenge(
    { challengeId: input.challengeId, relayEphemeralPublicKeyB64: b64(relayEph.publicKey), nonceB64: b64(challengeNonce), ciphertextB64: b64(ciphertext), expiresAt: input.expiresAt },
    { relayOrigin: input.relayOrigin, userId: input.userId, profileId: input.profileId, organizationId: input.organizationId, relayHostId, hostPublicKey: clientKp.publicKey, hostSecretKey: clientKp.secretKey, assignmentEpoch: 7, previousGeneration, resumeRequested: resume, now: () => 1_700_000_001_000 }
  )
  assert(bad === null, 'wrong key rejected')
  return {
    description: previousGeneration === undefined ? 'no previousGeneration (empty field), resumeRequested=false' : 'previousGeneration=6, resumeRequested=true',
    inputs: {
      relayOrigin: input.relayOrigin, relayEphemeralSecretKeyHex: hex(relayEph.secretKey), relayEphemeralPublicKeyHex: hex(relayEph.publicKey),
      challengeNonceHex: hex(challengeNonce), challengeSecretHex: hex(challengeSecret), challengeId: input.challengeId,
      issuedAt: input.issuedAt, expiresAt: input.expiresAt, userId: input.userId, profileId: input.profileId, organizationId: input.organizationId,
      relayHostId, hostSecretKeyHex: hex(hostKp.secretKey), hostPublicKeyHex: hex(hostKp.publicKey), assignmentEpoch: 7,
      previousGeneration: previousGeneration ?? null, resumeRequested: resume, hostNowForSkewCheck: 1_700_000_001_000
    },
    transcriptHex: hex(transcript), transcriptBase64url: Buffer.from(transcript).toString('base64url'),
    challengePlaintextHex: hex(plaintext),
    challengeBox: { algorithm: HP.HOST_CHALLENGE_BOX_ALGORITHM, nonceHex: hex(challengeNonce), ciphertextHex: hex(ciphertext), ciphertextBase64: b64(ciphertext) },
    hostChallengeMessage: { challengeId: input.challengeId, relayEphemeralPublicKeyB64: b64(relayEph.publicKey), nonceB64: b64(challengeNonce), ciphertextB64: b64(ciphertext), expiresAt: input.expiresAt },
    macInputHex: hex(macInput), proofHex: hex(expected), proofB64
  }
}
// upstream's own transcript test vector (contract.test.ts)
{
  const t: Uint8Array = HP.buildHostProofTranscript({ relayOrigin: 'https://relay.onorca.dev', relayEphemeralPublicKey: new Uint8Array(32).fill(1), challengeNonce: new Uint8Array(24).fill(4), challengeId: 'challenge-1', issuedAt: 1_700_000_000_000, expiresAt: 1_700_000_010_000, userId: 'user-1', profileId: 'profile-1', organizationId: 'org-1', relayHostId: 'abcdefghijklmnop', hostPublicKey: new Uint8Array(32).fill(2), assignmentEpoch: 7, previousGeneration: 6, resumeRequested: true })
  const want = 'AAAACHByb3RvY29sAAAAGG9yY2EtcmVsYXktaG9zdC1wcm9vZi92MQAAAAd2ZXJzaW9uAAAAAQEAAAALcmVsYXlPcmlnaW4AAAAYaHR0cHM6Ly9yZWxheS5vbm9yY2EuZGV2AAAAF3JlbGF5RXBoZW1lcmFsUHVibGljS2V5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAAAADmNoYWxsZW5nZU5vbmNlAAAAGAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAAAAAtjaGFsbGVuZ2VJZAAAAAtjaGFsbGVuZ2UtMQAAAAhpc3N1ZWRBdAAAAAgAAAGLz-VoAAAAAAlleHBpcmVzQXQAAAAIAAABi8_ljxAAAAAGdXNlcklkAAAABnVzZXItMQAAAAlwcm9maWxlSWQAAAAJcHJvZmlsZS0xAAAADm9yZ2FuaXphdGlvbklkAAAABW9yZy0xAAAAC3JlbGF5SG9zdElkAAAAEGFiY2RlZmdoaWprbG1ub3AAAAANaG9zdFB1YmxpY0tleQAAACACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgAAAA9hc3NpZ25tZW50RXBvY2gAAAAIAAAAAAAAAAcAAAAScHJldmlvdXNHZW5lcmF0aW9uAAAACAAAAAAAAAAGAAAAD3Jlc3VtZVJlcXVlc3RlZAAAAAEB'
  assert(Buffer.from(t).toString('base64url') === want, 'upstream contract.test transcript reproduced')
}
const relayHostProof = {
  description: 'Relay host-proof: relay seals (transcript, secret) to the static host box key with an ephemeral relay key; host opens it, validates fields, answers HMAC-SHA256(secret, "orca-relay-host-proof/v1\\0ack\\0"||transcript).',
  cases: [hostProofCase(6, true), hostProofCase(undefined, false)]
}

// ---------- write ----------
const out = resolve(dirname(fileURLToPath(import.meta.url)), 'vectors')
mkdirSync(out, { recursive: true })
const w = (n: string, v: unknown) => writeFileSync(resolve(out, n), JSON.stringify(v, null, 2) + '\n')
w('e2ee-v2-relay.json', relayCase)
w('e2ee-v2-direct.json', directCase)
w('device-proofs.json', deviceProofs)
w('relay-host-proof.json', relayHostProof)
w('upstream-crosscheck.json', { pinned: 'orca@8e2fc87', ...(globalThis as any).__fx, note: 'Upstream fixture uses an injected shared secret (0x05 fill), not a real DH output; it pins transcript + HKDF only.' })
console.log('OK: all assertions passed; vectors written to', out)
