// Spike 6: which limit bounds application payloads on the spliced data path?
import { assign, connectControl, loadHostKey, mintFor, sleep } from './host-client.mjs'
import { createInvite, splice } from './flow.mjs'
const origin = process.env.RELAY_ORIGIN ?? 'http://127.0.0.1:18080'
const hostKey = loadHostKey()
const KiB = 1024, MiB = 1024 * KiB
const sizes = [['512 KiB', 512 * KiB], ['1 MiB', MiB], ['1 MiB + 1', MiB + 1], ['4 MiB', 4 * MiB], ['8 MiB', 8 * MiB], ['8 MiB + 1', 8 * MiB + 1], ['9 MiB', 9 * MiB]]
const tok = await mintFor(hostKey)
const a = await assign(origin, tok, hostKey.relayHostId, true)
const s = await connectControl({ origin, token: tok, hostKey, epoch: a.body.assignmentEpoch, lease: a.body.lease })
const rows = []
let spliceCount = 0 // pre-auth admission is 30 attempts/source/minute (RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute); one splice = 2 attempts
for (const dir of ['phone->host', 'host->phone']) {
  for (const [label, n] of sizes) {
    if (spliceCount > 0 && spliceCount % 10 === 0) { console.log('(pacing 62s for pre-auth rate limit)'); await sleep(62000) }
    spliceCount++
    const inv = await createInvite(s)
    const sp = await splice({ s, origin, credential: inv.inviteToken, generation: s.ack.generation, hostId: hostKey.relayHostId })
    const [from, to] = dir === 'phone->host' ? [sp.phone.ws, sp.hostData] : [sp.hostData, sp.phone.ws]
    const payload = Buffer.alloc(n, 0x61)
    const t0 = performance.now()
    const result = await new Promise((resolve) => {
      let done = false
      const fin = (r) => { if (!done) { done = true; clearTimeout(timer); resolve({ ...r, ms: Math.round(performance.now() - t0) }) } }
      const timer = setTimeout(() => fin({ pass: false, why: 'timeout' }), 20000)
      to.once('message', (d) => fin({ pass: d.length === n, received: d.length }))
      from.once('close', (code, reason) => fin({ pass: false, why: `sender closed ${code} ${reason.toString()}` }))
      to.once('close', (code, reason) => fin({ pass: false, why: `receiver closed ${code} ${reason.toString()}` }))
      from.send(payload, { binary: true })
    })
    rows.push({ dir, size: label, bytes: n, ...result })
    console.log(JSON.stringify(rows.at(-1)))
    sp.phone.ws.terminate(); sp.hostData.terminate()
    await sleep(400)
  }
}
// Control socket (1 MiB limit): pad an auth-refresh-shaped JSON to an exact byte length.
const pad = (n) => { const head = '{"type":"auth-refresh","relayJwt":"'; const tail = '"}'; return head + 'x'.repeat(n - head.length - tail.length) + tail }
for (const [label, n] of [['control 1 MiB - 1 KiB', MiB - KiB], ['control 1 MiB', MiB], ['control 1 MiB + 1', MiB + 1]]) {
  const t = await mintFor(hostKey)
  const c = await connectControl({ origin, token: t, hostKey, epoch: a.body.assignmentEpoch, lease: a.body.lease })
  c.autoPong = true
  c.ws.send(pad(n))
  const r = await Promise.race([c.waitClose(3000).then((x) => ({ closed: x })), sleep(2500).then(() => ({ closed: null }))])
  console.log(JSON.stringify({ dir: 'host->relay control', size: label, bytes: n, pass: r.closed === null, closed: r.closed }))
  c.ws.terminate(); await sleep(400)
}
process.exit(0)
