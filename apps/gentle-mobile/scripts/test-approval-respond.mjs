import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import './mobile-test-hooks.mjs'

const { WAITING_FOR_MAC, scopeOf, buildRespond, withSignature, replyOutcome, errorOutcome, signFailureOutcome, createResponder, hostFingerprint, newIdem } =
  await import('../src/approval-respond.ts')
const { parseApproval } = await import('../src/ui/approvals.ts')

const v = JSON.parse(readFileSync(new URL('../../../docs/vectors/phone-requests.json', import.meta.url)))
const vec = id => v.valid.find(x => x.content?.request_id === id)
const fingerprint = hexToBytes(v.host_fingerprint)

const itemOf = (vector, revision) => parseApproval({
  request_id: vector.content.request_id, type: vector.content.type, ...(vector.content.tool ? { tool: vector.content.tool } : {}),
  title: vector.content.title, message: vector.content.message, ...(vector.content.options.length ? { options: vector.content.options } : {}),
  digest: vector.digest, host_nonce: v.host_nonce, expires: vector.input.expires,
}, { epoch: vector.input.epoch, revision })

test('the tool request signs exactly the vector bytes', () => {
  const vector = vec('req-tool-1')
  const item = itemOf(vector, vector.input.revision)
  const built = buildRespond({ item, sessionId: vector.input.session_id, fingerprint, decision: { kind: 'allow_once' }, idem: vector.input.idem })
  assert.equal(bytesToHex(built.message), vector.message)
  assert.deepEqual(built.unsigned, {
    session_id: 'sess-1', epoch: 'epoch-a', revision: 43, request_id: 'req-tool-1', host_nonce: v.host_nonce, digest: vector.digest,
    decision: 'allow_once', expires: 1800000120, idem: 'idem-resp-tool-0001',
  })
})

test('the ask_user request signs exactly the vector bytes, naming the option index', () => {
  const vector = vec('req-ask-2')
  const item = itemOf(vector, vector.input.revision)
  const built = buildRespond({ item, sessionId: vector.input.session_id, fingerprint, decision: { kind: 'answer', index: 1 }, idem: vector.input.idem })
  assert.equal(bytesToHex(built.message), vector.message)
  assert.equal(built.unsigned.decision, 'answer:1')
})

test('a decision the request does not allow is refused before anything is built', () => {
  const tool = vec('req-tool-1')
  const ask = vec('req-ask-1')
  const make = (vector, decision) => () => buildRespond({ item: itemOf(vector, 1), sessionId: 's', fingerprint, decision, idem: 'i'.repeat(16) })
  assert.throws(make(tool, { kind: 'answer', index: 0 }), { code: 'BadDecision' })
  assert.throws(make(ask, { kind: 'deny' }), { code: 'BadDecision' })
  assert.throws(make(ask, { kind: 'answer', index: 3 }), { code: 'BadDecision' })
})

test('the signature goes on the wire as canonical Base64 of the DER bytes', () => {
  const unsigned = { session_id: 's' }
  const out = withSignature(unsigned, '3006020101020101')
  assert.equal(out.sig, Buffer.from('3006020101020101', 'hex').toString('base64'))
  assert.equal(out.session_id, 's')
})

test('the host fingerprint is the SHA-256 of the 32-byte host key; anything else is refused', () => {
  const key = Buffer.alloc(32, 7)
  const out = hostFingerprint(key.toString('base64'))
  assert.equal(bytesToHex(out), createHash('sha256').update(key).digest('hex'))
  assert.throws(() => hostFingerprint(Buffer.alloc(31, 7).toString('base64')))
  assert.throws(() => hostFingerprint('not base64!'))
})

test('a fresh idem is 16 to 64 printable characters and differs each time', () => {
  const a = newIdem()
  const b = newIdem()
  assert.match(a, /^[\x21-\x7e]{16,64}$/)
  assert.notEqual(a, b)
})

test('replies: resolved and already_resolved close quietly', () => {
  assert.deepEqual(replyOutcome({ status: 'resolved' }), { close: true, message: null })
  assert.deepEqual(replyOutcome({ status: 'already_resolved' }), { close: true, message: null })
  assert.equal(replyOutcome({ status: 'surprise' }).close, false)
  assert.equal(replyOutcome(null).close, false)
})

const hostError = detail => Object.assign(new Error('Host refused the request'), { code: 'host_error', detail })

test('host errors map to short plain words', () => {
  assert.deepEqual(errorOutcome(hostError('conflict')), { close: true, message: 'Answered elsewhere' })
  assert.deepEqual(errorOutcome(hostError('expired')), { close: true, message: 'This request expired' })
  assert.equal(errorOutcome(hostError('invalid')).close, true)
  assert.equal(errorOutcome(hostError('unauthorized')).close, true)
  assert.match(errorOutcome(hostError('unauthorized')).message, /Mac/)
  const odd = errorOutcome(hostError('unknown_method'))
  assert.equal(odd.close, false)
  assert.match(odd.message, /Mac/)
})

test('every approval signing failure keeps the sheet open with a message of its own', () => {
  const texts = new Map()
  for (const reason of ['cancelled', 'auth_failed', 'key_invalidated', 'no_secure_lock', 'unavailable']) {
    const out = signFailureOutcome(Object.assign(new Error(reason), { reason }))
    assert.equal(out.close, false, `${reason} keeps the sheet open`)
    assert.ok(out.message && out.message.length < 120)
    texts.set(reason, out.message)
  }
  assert.equal(new Set(texts.values()).size, 5)
  assert.equal(signFailureOutcome(new Error('x')).close, false)
})

// ---- the responder

function rig(overrides = {}) {
  const vector = vec('req-tool-1')
  const r = {
    vector, item: itemOf(vector, 43), signed: [], sent: [], sleeps: [], idems: 0, clock: (vector.input.expires - 100) * 1000,
    ctx: { sessionId: 'sess-1', approveAlias: 'gr-approve-' + 'a'.repeat(32), hostKeyB64: Buffer.alloc(32, 1).toString('base64') },
    ...overrides,
  }
  r.responder = createResponder({
    fingerprint: () => fingerprint,
    sign: async (alias, message, prompt) => { r.signed.push({ alias, message, prompt }); return r.der ?? '3006020101020101' },
    send: async params => { r.sent.push(params); return r.reply(r.sent.length, params) },
    newIdem: () => `idem-number-${String(++r.idems).padStart(8, '0')}`,
    now: () => r.clock,
    sleep: async ms => { r.sleeps.push(ms); r.clock += ms },
  })
  r.reply = () => ({ status: 'resolved' })
  return r
}

test('approve: signs once with the approval key and a fixed prompt, sends the signed request, closes', async () => {
  const r = rig()
  const out = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.deepEqual(out, { close: true, message: null })
  assert.equal(r.signed.length, 1)
  assert.equal(r.signed[0].alias, r.ctx.approveAlias)
  assert.equal(r.signed[0].prompt.title, 'Approve on your Mac?')
  assert.ok(!r.signed[0].prompt.subtitle.includes('rm -rf'), 'the prompt never carries the request text')
  assert.equal(r.sent.length, 1)
  assert.equal(r.sent[0].decision, 'allow_once')
  assert.equal(r.sent[0].idem, 'idem-number-00000001')
  assert.equal(r.sent[0].request_id, 'req-tool-1')
  assert.equal(r.sent[0].revision, 43)
  assert.equal(r.sent[0].sig, Buffer.from('3006020101020101', 'hex').toString('base64'))
  assert.equal(bytesToHex(r.signed[0].message).length > 0, true)
})

test('a transport loss retries the same signed request, same idem, with one prompt only', async () => {
  const r = rig()
  r.reply = n => { if (n < 3) throw Object.assign(new Error('closed'), { code: 'closed' }); return { status: 'already_resolved' } }
  const out = await r.responder.respond(r.ctx, r.item, { kind: 'deny' })
  assert.deepEqual(out, { close: true, message: null })
  assert.equal(r.sent.length, 3)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
  assert.equal(new Set(r.sent.map(p => p.sig)).size, 1)
  assert.equal(r.signed.length, 1)
  assert.equal(r.sleeps.length, 2)
  assert.equal(r.idems, 1)
})

test('after the retries give up the sheet stays open, and the next tap reuses the signature and idem', async () => {
  const r = rig()
  r.reply = n => { if (n <= 4) throw Object.assign(new Error('timeout'), { code: 'timeout' }); return { status: 'resolved' } }
  const first = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.equal(first.close, false)
  assert.match(first.message, /Mac/)
  assert.equal(r.sent.length, 4)
  const second = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.deepEqual(second, { close: true, message: null })
  assert.equal(r.signed.length, 1, 'no second fingerprint prompt')
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
})

test('another decision on the same request gets a new idem and its own signature', async () => {
  const r = rig()
  r.reply = n => { if (n === 1) throw Object.assign(new Error('x'), { code: 'closed' }); return { status: 'resolved' } }
  r.clock = r.item.expires * 1000 - 1 // no time left to retry
  const first = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.equal(first.close, false)
  const second = await r.responder.respond(r.ctx, r.item, { kind: 'deny' })
  assert.equal(second.close, true)
  assert.equal(r.signed.length, 2)
  assert.notEqual(r.sent[0].idem, r.sent[1].idem)
})

test('retries stop at the request deadline', async () => {
  const r = rig()
  r.clock = r.item.expires * 1000 - 1500
  r.reply = () => { throw Object.assign(new Error('x'), { code: 'closed' }) }
  const out = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.equal(out.close, false)
  assert.ok(r.sent.length <= 2)
})

test('a host refusal is final: no retry, mapped, and a closing outcome forgets the signature', async () => {
  const r = rig()
  r.reply = () => { throw hostError('conflict') }
  assert.deepEqual(await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' }), { close: true, message: 'Answered elsewhere' })
  assert.equal(r.sent.length, 1)
  assert.equal(r.sleeps.length, 0)
  await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.equal(r.signed.length, 2, 'a closed request is signed afresh')
})

const pendingError = () => hostError('pending')

test('pending then resolved: the same signed request is sent again, waiting is announced, success', async () => {
  const r = rig()
  r.reply = n => { if (n < 3) throw pendingError(); return { status: 'resolved' } }
  const heard = []
  r.responder.subscribe(scopeOf(undefined, 'sess-1'), e => heard.push(e.kind))
  const out = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.deepEqual(out, { close: true, message: null })
  assert.equal(r.sent.length, 3)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
  assert.equal(new Set(r.sent.map(p => p.sig)).size, 1)
  assert.equal(r.signed.length, 1)
  assert.equal(r.idems, 1)
  assert.deepEqual(r.sleeps, [1000, 2000])
  assert.ok(heard.includes('waiting'))
  assert.equal(WAITING_FOR_MAC, 'Waiting for the Mac…')
})

test('pending until the request expires ends with a final Not confirmed message', async () => {
  const r = rig()
  r.reply = () => { throw pendingError() }
  const out = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.deepEqual(out, { close: true, message: 'Not confirmed — check the Mac' })
  assert.ok(r.sent.length > 4, 'pending is retried beyond the transport retry budget')
  assert.equal(new Set(r.sent.map(p => p.sig)).size, 1)
  assert.ok(r.sleeps.every(ms => ms <= 4000))
  assert.ok(r.clock <= r.item.expires * 1000)
})

test('pending then conflict ends as conflict', async () => {
  const r = rig()
  r.reply = n => { if (n < 2) throw pendingError(); throw hostError('conflict') }
  assert.deepEqual(await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' }), { close: true, message: 'Answered elsewhere' })
  assert.equal(r.sent.length, 2)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
})

test('cancelled and failed authentication send nothing and keep the sheet open', async () => {
  for (const reason of ['cancelled', 'auth_failed', 'key_invalidated']) {
    const r = rig()
    r.responder = createResponder({
      fingerprint: () => fingerprint, sign: async () => { throw Object.assign(new Error(reason), { reason }) },
      send: async p => { r.sent.push(p); return { status: 'resolved' } }, newIdem, now: () => r.clock, sleep: async () => {},
    })
    const out = await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
    assert.equal(out.close, false, reason)
    assert.equal(r.sent.length, 0, reason)
  }
})

test('nothing is signed for an unverified, expired or unusable request', async () => {
  const r = rig()
  const bad = { ...r.item, verified: false }
  const unverified = await r.responder.respond(r.ctx, bad, { kind: 'allow_once' })
  assert.equal(unverified.close, false)
  assert.match(unverified.message, /answer on the Mac/i)
  r.clock = r.item.expires * 1000
  assert.deepEqual(await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' }), { close: true, message: 'This request expired' })
  r.clock = (r.item.expires - 10) * 1000
  assert.equal((await r.responder.respond({ ...r.ctx, approveAlias: undefined }, r.item, { kind: 'allow_once' })).close, false)
  const misfit = await r.responder.respond(r.ctx, r.item, { kind: 'answer', index: 0 })
  assert.equal(misfit.close, false)
  assert.match(misfit.message, /does not fit/)
  const noHost = createResponder({
    fingerprint: () => { throw new Error('bad key') }, sign: async () => { r.signed.push(1); return '30' },
    send: async () => ({ status: 'resolved' }), newIdem, now: () => r.clock, sleep: async () => {},
  })
  const lost = await noHost.respond(r.ctx, r.item, { kind: 'allow_once' })
  assert.equal(lost.close, false)
  assert.match(lost.message, /which Mac/, 'a bad host key is not blamed on the answer')
  assert.doesNotMatch(lost.message, /does not fit/)
  const noKey = await r.responder.respond({ ...r.ctx, hostKeyB64: undefined }, r.item, { kind: 'allow_once' })
  assert.match(noKey.message, /which Mac/)
  assert.equal(r.signed.length, 0)
  assert.equal(r.sent.length, 0)
})

// ---- the responder outlives any one sheet

const failing = r => { r.reply = () => { throw Object.assign(new Error('x'), { code: 'closed' }) } }

test('a signed request is reused by a later sheet for the same request, whatever object it holds', async () => {
  const r = rig()
  failing(r)
  r.clock = r.item.expires * 1000 - 1
  assert.equal((await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })).close, false)
  r.reply = () => ({ status: 'resolved' })
  // A remounted sheet holds a copy of the event (the feed was refolded), not the same object.
  const copy = { ...r.item, options: [...r.item.options] }
  assert.equal((await r.responder.respond({ ...r.ctx }, copy, { kind: 'allow_once' })).close, true)
  assert.equal(r.signed.length, 1, 'no second prompt')
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
})

test('a signature is not reused when the revision, digest, epoch, session or Mac differs', async () => {
  const r = rig()
  failing(r)
  r.clock = r.item.expires * 1000 - 1
  await r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  const other = v.valid.find(x => x.content?.request_id === 'req-ask-1').digest
  const variants = [
    [r.ctx, { ...r.item, revision: r.item.revision + 1 }],
    [r.ctx, { ...r.item, digest: other }],
    [r.ctx, { ...r.item, epoch: 'epoch-b' }],
    [{ ...r.ctx, sessionId: 'sess-2' }, r.item],
    [{ ...r.ctx, conn: 'gr-conn-2' }, r.item],
  ]
  for (const [ctx, item] of variants) await r.responder.respond(ctx, item, { kind: 'allow_once' })
  assert.equal(r.signed.length, 1 + variants.length)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1 + variants.length)
})

test('outcomes go to the sheet that is mounted, also one that mounts after the answer finished', async () => {
  const r = rig()
  const scope = scopeOf('gr-conn-1', 'sess-1')
  const ctx = { ...r.ctx, conn: 'gr-conn-1' }
  const early = []
  const off = r.responder.subscribe(scope, e => early.push(e))
  assert.equal(r.responder.busy(scope), false)
  const pendingAnswer = r.responder.respond(ctx, r.item, { kind: 'allow_once' })
  assert.equal(r.responder.busy(scope), true)
  off() // the sheet unmounts (a reconnect) while the answer is in flight
  await pendingAnswer
  assert.equal(r.responder.busy(scope), false)
  assert.deepEqual(early.map(e => e.kind), ['busy'])
  const late = []
  const offLate = r.responder.subscribe(scope, e => late.push(e))
  assert.deepEqual(late.map(e => [e.kind, e.requestId, e.outcome]), [['outcome', 'req-tool-1', { close: true, message: null }]])
  const other = []
  r.responder.subscribe(scopeOf('gr-conn-1', 'sess-9'), e => other.push(e))
  assert.deepEqual(other, [], 'another session sees nothing')
  offLate()
  const live = []
  r.responder.subscribe(scope, e => live.push(e.kind))
  await r.responder.respond(ctx, r.item, { kind: 'deny' })
  assert.deepEqual(live, ['busy', 'busy', 'outcome'].slice(0, live.length))
  assert.ok(live.includes('outcome'))
})

test('a second tap while the same answer is in flight does not start another', async () => {
  const r = rig()
  let release
  r.responder = createResponder({
    fingerprint: () => fingerprint, sign: async () => { r.signed.push(1); return '3006020101020101' },
    send: () => new Promise(resolve => { release = () => resolve({ status: 'resolved' }) }),
    newIdem, now: () => r.clock, sleep: async () => {},
  })
  const first = r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  const second = r.responder.respond(r.ctx, r.item, { kind: 'allow_once' })
  await new Promise(resolve => setTimeout(resolve, 5))
  release()
  assert.deepEqual(await first, await second)
  assert.equal(r.signed.length, 1)
})
