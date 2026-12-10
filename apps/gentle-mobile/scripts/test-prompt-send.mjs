import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import './mobile-test-hooks.mjs'

const { MAX_PROMPT_BYTES, validatePrompt, promptSubtitle, buildPrompt, promptReplyOutcome, promptErrorOutcome, createSender } =
  await import('../src/prompt-send.ts')

const v = JSON.parse(readFileSync(new URL('../../../docs/vectors/phone-requests.json', import.meta.url)))
const vector = v.valid.find(x => x.method === 'session.prompt')
const fingerprint = hexToBytes(v.host_fingerprint)

test('the prompt signs exactly the vector bytes and sends the seven fields', () => {
  const i = vector.input
  const built = buildPrompt({ fingerprint, sessionId: i.session_id, epoch: i.epoch, revision: i.revision, text: i.text, expires: i.expires, idem: i.idem })
  assert.equal(bytesToHex(built.message), vector.message)
  assert.deepEqual(built.unsigned, i)
})

test('validation: empty, blank, too long, CR, control characters', () => {
  assert.deepEqual(validatePrompt(''), { ok: false, reason: 'empty' })
  assert.deepEqual(validatePrompt(' \n\t '), { ok: false, reason: 'blank' })
  assert.deepEqual(validatePrompt('a'.repeat(MAX_PROMPT_BYTES + 1)), { ok: false, reason: 'too_long', bytes: MAX_PROMPT_BYTES + 1 })
  assert.equal(validatePrompt('a'.repeat(MAX_PROMPT_BYTES)).ok, true)
  assert.equal(MAX_PROMPT_BYTES, 4000)
  // the limit counts UTF-8 bytes, not characters: 2000 accented letters are 4000 bytes, 2001 are not
  assert.equal(validatePrompt('é'.repeat(2000)).ok, true)
  assert.equal(validatePrompt('é'.repeat(2001)).reason, 'too_long')
  assert.equal(validatePrompt('a\rb').reason, 'control')
  for (const c of ['\u0000', '\u0007', '\u001b', '\u007f', '\u0085', '\u009f']) assert.equal(validatePrompt(`a${c}b`).reason, 'control', JSON.stringify(c))
  assert.equal(validatePrompt('a\ud800b').reason, 'malformed')
})

test('validation: CRLF becomes LF, tab and newline stay, the emoji counts four bytes', () => {
  assert.deepEqual(validatePrompt('one\r\ntwo\tthree\nfour'), { ok: true, text: 'one\ntwo\tthree\nfour', bytes: 18 })
  assert.deepEqual(validatePrompt('😀'), { ok: true, text: '😀', bytes: 4 })
})

test('the prompt subtitle is the first line, shortened for the prompt only', () => {
  assert.equal(promptSubtitle('Run the tests\nthen commit'), 'Run the tests')
  assert.equal(promptSubtitle('\n  \n  second line  \nthird'), 'second line')
  const long = promptSubtitle('x'.repeat(200))
  assert.ok(long.length <= 60 && long.endsWith('…'))
  assert.equal(promptSubtitle('😀'.repeat(100)).includes('\ud83d…'), false, 'never cuts a pair in half')
})

test('replies map to short plain messages', () => {
  assert.deepEqual(promptReplyOutcome({ status: 'accepted' }), { sent: true, message: 'Sent' })
  assert.deepEqual(promptReplyOutcome({ status: 'replayed' }), { sent: true, message: 'Sent' })
  assert.equal(promptReplyOutcome({ status: 'surprise' }).sent, false)
  assert.equal(promptReplyOutcome(null).sent, false)
})

const hostError = detail => Object.assign(new Error('Host refused the request'), { code: 'host_error', detail })

test('host refusals map to short plain messages and none counts as sent', () => {
  assert.deepEqual(promptErrorOutcome(hostError('conflict')), { sent: false, message: 'The Mac is busy, try again when it\'s idle' })
  assert.deepEqual(promptErrorOutcome(hostError('unauthorized')), { sent: false, message: 'This phone can\'t send replies; the Mac didn\'t turn on phone input' })
  const texts = new Set()
  for (const detail of ['conflict', 'expired', 'invalid', 'unauthorized', 'other']) {
    const out = promptErrorOutcome(hostError(detail))
    assert.equal(out.sent, false)
    assert.ok(out.message.length < 100)
    texts.add(out.message)
  }
  assert.equal(texts.size, 5)
})

// ---- the sender

function rig() {
  const r = {
    signed: [], sent: [], sleeps: [], idems: 0, clock: 1_800_000_000_000,
    ctx: { conn: 'c1', sessionId: 'sess-1', approveAlias: 'gr-approve-' + 'a'.repeat(32), hostKeyB64: Buffer.alloc(32, 1).toString('base64') },
    target: { epoch: 'epoch-a', revision: 42 },
    reply: () => ({ status: 'accepted' }),
  }
  r.sender = createSender({
    fingerprint: () => fingerprint,
    sign: async (alias, message, prompt) => { r.signed.push({ alias, message, prompt }); r.der ??= '3006020101020101'; return r.der },
    send: async params => { r.sent.push(params); return r.reply(r.sent.length, params) },
    newIdem: () => `idem-number-${String(++r.idems).padStart(8, '0')}`,
    now: () => r.clock,
    sleep: async ms => { r.sleeps.push(ms); r.clock += ms + (r.jump ?? 0) },
  })
  return r
}

test('send: signs once behind the prompt, sends the signed request for 85 s, says Sent', async () => {
  const r = rig()
  const out = await r.sender.send(r.ctx, r.target, 'Run the tests\nplease')
  assert.deepEqual(out, { sent: true, message: 'Sent' })
  assert.equal(r.signed.length, 1)
  assert.equal(r.signed[0].alias, r.ctx.approveAlias)
  assert.deepEqual(r.signed[0].prompt, { title: 'Send to your Mac?', subtitle: 'Run the tests' })
  assert.equal(r.sent.length, 1)
  const p = r.sent[0]
  assert.deepEqual(Object.keys(p).sort(), ['epoch', 'expires', 'idem', 'revision', 'session_id', 'sig', 'text'])
  assert.equal(p.text, 'Run the tests\nplease')
  // 85 s: room for the fingerprint prompt inside the host window (60 s + 30 s skew).
  assert.equal(p.expires, 1_800_000_085)
  assert.equal(p.revision, 42)
  assert.equal(p.sig, Buffer.from('3006020101020101', 'hex').toString('base64'))
})

test('invalid text signs and sends nothing', async () => {
  const r = rig()
  const out = await r.sender.send(r.ctx, r.target, '  ')
  assert.equal(out.sent, false)
  assert.equal(r.signed.length + r.sent.length, 0)
})

test('CRLF is sent as LF, the text that was signed', async () => {
  const r = rig()
  await r.sender.send(r.ctx, r.target, 'a\r\nb')
  assert.equal(r.sent[0].text, 'a\nb')
})

test('pending then accepted: the same signed request goes again, no second fingerprint', async () => {
  const r = rig()
  r.reply = n => { if (n < 3) throw hostError('pending'); return { status: 'replayed' } }
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.deepEqual(out, { sent: true, message: 'Sent' })
  assert.equal(r.signed.length, 1)
  assert.equal(r.sent.length, 3)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 1)
  assert.equal(new Set(r.sent.map(p => p.sig)).size, 1)
  assert.deepEqual(r.sleeps, [1000, 2000])
})

test('pending until the signed time runs out is not success', async () => {
  const r = rig()
  r.reply = () => { throw hostError('pending') }
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(out.sent, false)
  assert.match(out.message, /Not confirmed/)
})

test('a transport loss retries the same request, then keeps it for the next tap', async () => {
  const r = rig()
  r.reply = () => { throw Object.assign(new Error('closed'), { code: 'closed' }) }
  const lost = await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(lost.sent, false)
  assert.match(lost.message, /Could not reach your Mac/)
  assert.equal(r.sent.length, 4)
  assert.equal(r.signed.length, 1)
  r.reply = () => ({ status: 'accepted' })
  const again = await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(again.sent, true)
  assert.equal(r.signed.length, 1, 'the retry with the same text, revision and epoch needs no second fingerprint')
  assert.equal(r.sent.at(-1).idem, r.sent[0].idem)
})

test('different text, revision or epoch signs again with a new idem', async () => {
  const r = rig()
  r.reply = () => { throw Object.assign(new Error('closed'), { code: 'closed' }) }
  await r.sender.send(r.ctx, r.target, 'hello')
  await r.sender.send(r.ctx, r.target, 'hello there')
  // the same text after a lost send asks first (see the warning tests), so each of these takes a second tap
  for (const target of [{ ...r.target, revision: 43 }, { ...r.target, epoch: 'epoch-b' }]) {
    await r.sender.send(r.ctx, target, 'hello')
    await r.sender.send(r.ctx, target, 'hello')
  }
  assert.equal(r.signed.length, 4)
  assert.equal(new Set(r.sent.map(p => p.idem)).size, 4)
})

test('a request past its own expiry is signed again', async () => {
  const r = rig()
  r.reply = () => { throw Object.assign(new Error('closed'), { code: 'closed' }) }
  await r.sender.send(r.ctx, r.target, 'hello')
  r.clock += 86_000
  const warn = await r.sender.send(r.ctx, r.target, 'hello')
  assert.match(warn.message, /may already have reached/, 'the old request may have landed')
  await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(r.signed.length, 2)
})

test('a final refusal drops the signed request: the next tap signs a new one', async () => {
  const r = rig()
  r.reply = () => { throw hostError('conflict') }
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.deepEqual(out, { sent: false, message: 'The Mac is busy, try again when it\'s idle' })
  assert.equal(r.sent.length, 1)
  r.reply = () => ({ status: 'accepted' })
  await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(r.signed.length, 2)
  assert.notEqual(r.sent[1].idem, r.sent[0].idem)
})

const lose = () => { throw Object.assign(new Error('closed'), { code: 'closed' }) }

test('after a not-confirmed send, the same text at a new revision warns first; a second tap sends', async () => {
  const r = rig()
  r.reply = lose
  await r.sender.send(r.ctx, r.target, 'hello')
  assert.equal(r.signed.length, 1)
  const sentBefore = r.sent.length
  r.reply = () => ({ status: 'accepted' })
  const warn = await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'hello')
  assert.deepEqual(warn, { sent: false, message: 'This may already have reached the Mac — send again?' })
  assert.equal(r.signed.length, 1, 'the warning signs nothing')
  assert.equal(r.sent.length, sentBefore, 'and sends nothing')
  const out = await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'hello')
  assert.deepEqual(out, { sent: true, message: 'Sent' })
  assert.equal(r.signed.length, 2)
})

test('no warning for other text, for the same revision, or after the Mac answered', async () => {
  const r = rig()
  r.reply = lose
  await r.sender.send(r.ctx, r.target, 'hello')
  r.reply = () => ({ status: 'accepted' })
  assert.equal((await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'other')).sent, true)
  assert.equal((await r.sender.send(r.ctx, r.target, 'hello')).sent, true, 'same revision reuses the signed request')
  assert.equal((await r.sender.send(r.ctx, { ...r.target, revision: 44 }, 'hello')).sent, true, 'the Mac answered, so the mark is gone')
})

test('a pending that never confirmed also warns on a new revision', async () => {
  const r = rig()
  r.reply = () => { throw hostError('pending') }
  await r.sender.send(r.ctx, r.target, 'hello')
  r.reply = () => ({ status: 'accepted' })
  const warn = await r.sender.send(r.ctx, { ...r.target, revision: 50 }, 'hello')
  assert.match(warn.message, /may already have reached/)
})

test('a loss, then the phone sleeps past the expiry: the retry is not sent, not confirmed, and the marker stays', async () => {
  const r = rig()
  r.reply = lose
  r.jump = 90_000 // the backoff sleep lasts past the signed expiry
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.deepEqual(out, { sent: false, message: 'Not confirmed — check the Mac' })
  assert.equal(r.sent.length, 1, 'no retry after the expiry')
  r.jump = 0
  r.reply = () => ({ status: 'accepted' })
  const warn = await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'hello')
  assert.match(warn.message, /may already have reached/)
  assert.equal(r.signed.length, 1)
})

test('a loss, then a retry that gets expired: not confirmed, marker kept, the next send warns', async () => {
  const r = rig()
  r.reply = n => { if (n === 1) lose(); throw hostError('expired') }
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.deepEqual(out, { sent: false, message: 'Not confirmed — check the Mac' })
  assert.equal(r.sent.length, 2)
  r.reply = () => ({ status: 'accepted' })
  const warn = await r.sender.send(r.ctx, r.target, 'hello')
  assert.match(warn.message, /may already have reached/, 'even at the same revision: the host said expired, so the old request is not reused')
  assert.equal(r.sent.length, 2)
  assert.equal((await r.sender.send(r.ctx, r.target, 'hello')).sent, true)
  assert.equal(r.signed.length, 2)
})

test('a pending, then a retry that gets expired, also keeps the marker', async () => {
  const r = rig()
  r.reply = n => { throw hostError(n === 1 ? 'pending' : 'expired') }
  const out = await r.sender.send(r.ctx, r.target, 'hello')
  assert.match(out.message, /Not confirmed/)
  assert.match((await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'hello')).message, /may already have reached/)
})

test('a refusal of the very first attempt clears everything: the same text at a new revision sends with no warning', async () => {
  const r = rig()
  r.reply = () => { throw hostError('conflict') }
  await r.sender.send(r.ctx, r.target, 'hello')
  r.reply = () => ({ status: 'accepted' })
  const out = await r.sender.send(r.ctx, { ...r.target, revision: 43 }, 'hello')
  assert.deepEqual(out, { sent: true, message: 'Sent' })
})

test('signing failures send nothing', async () => {
  const r = createRig()
  function createRig() {
    const x = { sent: 0 }
    x.sender = createSender({
      fingerprint: () => fingerprint,
      sign: async () => { throw Object.assign(new Error('x'), { reason: 'cancelled' }) },
      send: async () => { x.sent++; return { status: 'accepted' } },
      sleep: async () => {},
    })
    return x
  }
  const out = await r.sender.send({ sessionId: 's', approveAlias: 'a', hostKeyB64: 'k' }, { epoch: 'e', revision: 1 }, 'hi')
  assert.deepEqual(out, { sent: false, message: 'Cancelled. Nothing was sent.' })
  assert.equal(r.sent, 0)
})

test('no approval key or host key: nothing is signed', async () => {
  const r = rig()
  const noKey = await r.sender.send({ ...r.ctx, approveAlias: undefined }, r.target, 'hi')
  assert.equal(noKey.sent, false)
  const noHost = await r.sender.send({ ...r.ctx, hostKeyB64: undefined }, r.target, 'hi')
  assert.equal(noHost.sent, false)
  assert.equal(r.signed.length + r.sent.length, 0)
})

test('a second tap for the same message while one is in flight joins it', async () => {
  const r = rig()
  const [a, b] = await Promise.all([r.sender.send(r.ctx, r.target, 'hi'), r.sender.send(r.ctx, r.target, 'hi')])
  assert.deepEqual(a, b)
  assert.equal(r.signed.length, 1)
  assert.equal(r.sent.length, 1)
})
