// Throwaway Node host client for the Orca relay host-control protocol.
// Mirrors the checks of the pinned desktop host (src/main/runtime/mobile-cloud-relay/control-channel/relay-host-proof.ts):
// the transcript's relayOrigin must equal the origin this client dialled.
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import nacl from 'tweetnacl'
import WebSocket from 'ws'
import { HostHelloSchema, HostChallengeSchema, HostHelloAckSchema, HostChallengeAckSchema, RELAY_HOST_CAPABILITIES_HEADER, RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS, RELAY_ASSIGNMENT_LEASE_HEADER } from '@orca-cloud/relay-contract/control-messages'
import { buildHostChallengePlaintext, buildHostProofMacInput, buildHostProofTranscript } from '@orca-cloud/relay-contract/host-proof-transcript'
import { mint, relayHostIdFor } from './issuer.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const HOST_KEY = resolve(here, '../keys/host.json')

export function loadHostKey(path = HOST_KEY) {
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    const kp = nacl.box.keyPair()
    writeFileSync(path, JSON.stringify({ pub: Buffer.from(kp.publicKey).toString('base64'), sec: Buffer.from(kp.secretKey).toString('base64') }), { mode: 0o600 })
  }
  const j = JSON.parse(readFileSync(path, 'utf8'))
  const publicKey = new Uint8Array(Buffer.from(j.pub, 'base64'))
  const secretKey = new Uint8Array(Buffer.from(j.sec, 'base64'))
  return { publicKey, secretKey, relayHostId: relayHostIdFor(publicKey) }
}

export const IDENTITY = { sub: 'spike-user', prof: 'spike-profile', org: undefined }
export const mintFor = (hostKey, opts, over = {}) =>
  mint({ ...IDENTITY, relayHostId: hostKey.relayHostId, ...over }, opts)

export async function assign(relayOrigin, token, relayHostId, reconnect) {
  const res = await fetch(`${relayOrigin}/v1/assign`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ v: 1, relayHostId, ...(reconnect === undefined ? {} : { reconnect }) })
  })
  return { status: res.status, body: await res.json().catch(() => null) }
}

const wsUrl = (origin, path) => origin.replace(/^http/, 'ws') + path
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
export { sleep }

// Opens control, runs hello -> challenge -> proof; resolves a session object once host-hello-ack arrives.
// expectOrigin: the origin the host believes it is talking to (real host: the cellUrl it dialled).
export async function connectControl({ origin, token, hostKey, epoch, lease, previousGeneration, controlResumeSecret, expectOrigin = origin, log = () => {} }) {
  const headers = { authorization: `Bearer ${token}`, [RELAY_HOST_CAPABILITIES_HEADER]: RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS }
  if (lease) headers[RELAY_ASSIGNMENT_LEASE_HEADER] = lease
  const ws = new WebSocket(wsUrl(origin, '/v1/host/control'), { headers, perMessageDeflate: false })
  const s = { ws, frames: [], closed: null, listeners: [], pongs: 0, autoPong: true }
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())
  let resolveAck, rejectAck
  const acked = new Promise((res, rej) => { resolveAck = res; rejectAck = rej })
  let challenged = false
  ws.on('unexpected-response', (_req, res) => rejectAck(Object.assign(new Error(`HTTP ${res.statusCode} on upgrade`), { httpStatus: res.statusCode })))
  ws.on('error', (e) => rejectAck(e))
  ws.on('close', (code, reason) => {
    s.closed = { code, reason: reason.toString() }
    rejectAck(Object.assign(new Error(`closed ${code} ${reason}`), { closeCode: code, closeReason: reason.toString() }))
    for (const l of s.listeners) l(null)
  })
  ws.on('message', (raw, isBinary) => {
    if (isBinary) return
    const msg = JSON.parse(raw.toString())
    s.frames.push(msg)
    log('<-', msg.type)
    if (msg.type === 'host-challenge' && !challenged) {
      challenged = true
      const { type: _t, ...c } = msg
      const ch = HostChallengeSchema.parse(c)
      const relayEph = new Uint8Array(Buffer.from(ch.relayEphemeralPublicKeyB64, 'base64'))
      const nonce = new Uint8Array(Buffer.from(ch.nonceB64, 'base64'))
      const plain = nacl.box.open(new Uint8Array(Buffer.from(ch.ciphertextB64, 'base64')), nonce, relayEph, hostKey.secretKey)
      if (!plain) return rejectAck(new Error('challenge box did not open'))
      const dv = new DataView(plain.buffer, plain.byteOffset)
      const dom = Buffer.from('orca-relay-host-challenge/v1\0')
      const tlen = dv.getUint32(dom.length, false)
      const transcript = plain.slice(dom.length + 4, dom.length + 4 + tlen)
      const secret = plain.slice(dom.length + 4 + tlen)
      // Rebuild the transcript from what THIS host expects, compare byte for byte (relay origin included).
      const expected = buildHostProofTranscript({
        relayOrigin: expectOrigin, relayEphemeralPublicKey: relayEph, challengeNonce: nonce, challengeId: ch.challengeId,
        issuedAt: issuedAtOf(transcript),
        expiresAt: ch.expiresAt, userId: claims.sub, profileId: claims.prof, organizationId: claims.org ?? '',
        relayHostId: hostKey.relayHostId, hostPublicKey: hostKey.publicKey, assignmentEpoch: epoch,
        previousGeneration, resumeRequested: Boolean(controlResumeSecret)
      })
      if (Buffer.compare(Buffer.from(expected), Buffer.from(transcript)) !== 0) {
        s.transcriptMismatch = true
        log('transcript mismatch (host would reject; relayOrigin expected=' + expectOrigin + ')')
        return rejectAck(Object.assign(new Error('host rejects challenge: transcript mismatch'), { transcriptMismatch: true, ws }))
      }
      // plaintext also must be exactly domain|len|transcript|secret
      const rebuilt = buildHostChallengePlaintext(transcript, secret)
      if (Buffer.compare(Buffer.from(rebuilt), Buffer.from(plain)) !== 0) return rejectAck(new Error('plaintext layout mismatch'))
      const proof = createHmac('sha256', secret).update(buildHostProofMacInput(transcript)).digest()
      ws.send(JSON.stringify({ type: 'host-challenge-ack', ...HostChallengeAckSchema.parse({ challengeId: ch.challengeId, proofB64: proof.toString('base64') }) }))
      return
    }
    if (msg.type === 'host-hello-ack') {
      const { type: _t, ...a } = msg
      s.ack = HostHelloAckSchema.parse(a)
      resolveAck(s)
      return
    }
    if (msg.type === 'ping' && s.autoPong) { ws.send(JSON.stringify({ type: 'pong', t: msg.t })); s.pongs++ }
    for (const l of s.listeners) l(msg)
  })
  await new Promise((res, rej) => { ws.once('open', res); ws.once('unexpected-response', () => rej(new Error('upgrade refused'))); ws.once('error', rej) }).catch(() => {})
  if (ws.readyState === WebSocket.OPEN) {
    const hello = { v: 1, relayHostId: hostKey.relayHostId, assignmentEpoch: epoch, hostPublicKeyB64: Buffer.from(hostKey.publicKey).toString('base64'), appVersion: 'gentle-remote-spike/0' }
    if (previousGeneration !== undefined) hello.previousGeneration = previousGeneration
    if (controlResumeSecret) hello.controlResumeSecret = controlResumeSecret
    ws.send(JSON.stringify({ type: 'host-hello', ...HostHelloSchema.parse(hello) }))
  }
  s.until = (pred, ms = 20000) => new Promise((res, rej) => {
    const hit = s.frames.find(pred); if (hit) return res(hit)
    const t = setTimeout(() => rej(new Error('timeout waiting for frame')), ms)
    const l = (m) => { if (m === null) { clearTimeout(t); rej(new Error('closed ' + JSON.stringify(s.closed))) } else if (pred(m)) { clearTimeout(t); s.listeners = s.listeners.filter((x) => x !== l); res(m) } }
    s.listeners.push(l)
  })
  s.send = (type, body) => ws.send(JSON.stringify({ type, ...body }))
  s.waitClose = (ms = 20000) => new Promise((res, rej) => { if (s.closed) return res(s.closed); const t = setTimeout(() => rej(new Error('close timeout')), ms); ws.once('close', () => { clearTimeout(t); res(s.closed) }) })
  await acked
  return s
}

// issuedAt is in the relay's transcript; read it from the field list so the host can echo it into the expectation.
function issuedAtOf(transcript) {
  let o = 0; const dv = new DataView(transcript.buffer, transcript.byteOffset, transcript.byteLength)
  while (o < transcript.length) {
    const nl = dv.getUint32(o); const name = Buffer.from(transcript.slice(o + 4, o + 4 + nl)).toString(); o += 4 + nl
    const vl = dv.getUint32(o); if (name === 'issuedAt') return Number(dv.getBigUint64(o + 4)); o += 4 + vl
  }
  throw new Error('no issuedAt')
}

// Host data leg: dial /v1/host/data/<connId>, send host-data-auth, return ws.
export async function openHostData({ origin, connId, connTicket, generation }) {
  const ws = new WebSocket(wsUrl(origin, `/v1/host/data/${encodeURIComponent(connId)}`), { perMessageDeflate: false, maxPayload: 64 * 1024 * 1024 })
  await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej) })
  ws.send(JSON.stringify({ type: 'host-data-auth', v: 1, connTicket, generation }))
  return ws
}

// Phone side: dial /v1/connect/<hostId>, send relay-auth; resolves { ws, hello } on relay-hello.
export async function phoneConnect({ origin, relayHostId, credential, timeoutMs = 20000 }) {
  const ws = new WebSocket(wsUrl(origin, `/v1/connect/${relayHostId}`), { perMessageDeflate: false, maxPayload: 64 * 1024 * 1024 })
  const result = { ws, closed: null }
  ws.on('close', (code, reason) => { result.closed = { code, reason: reason.toString() } })
  await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); ws.once('unexpected-response', (_q, r) => rej(new Error('HTTP ' + r.statusCode))) })
  ws.send(JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential }))
  result.hello = await new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('relay-hello timeout')), timeoutMs)
    ws.once('close', (c, r) => { clearTimeout(t); rej(new Error(`closed before relay-hello ${c} ${r}`)) })
    ws.once('message', (raw) => { clearTimeout(t); res(JSON.parse(raw.toString())) })
  })
  return result
}

export const b64u32 = () => randomBytes(32).toString('base64url')
export const sha256b64u = (s) => createHash('sha256').update(s).digest('base64url')
