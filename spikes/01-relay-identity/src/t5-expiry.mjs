// Scenario 5: token expiry semantics (A: never refreshed; B: refreshed before exp). ~95 s.
import { assign, connectControl, loadHostKey, mintFor, sleep } from './host-client.mjs'
import { createInvite } from './flow.mjs'
const origin = process.env.RELAY_ORIGIN ?? 'http://127.0.0.1:18080'
const t0 = Date.now(); const el = () => ((Date.now() - t0) / 1000).toFixed(0).padStart(3) + 's'
const run = async (name, keyFile, refresh) => {
  const hk = loadHostKey(new URL(`../keys/${keyFile}`, import.meta.url).pathname)
  const tok = await mintFor(hk, { ttlSec: 10 })
  const a = await assign(origin, tok, hk.relayHostId)
  const s = await connectControl({ origin, token: tok, hostKey: hk, epoch: a.body.assignmentEpoch, lease: a.body.lease })
  console.log(el(), name, 'active; token exp in 10s')
  if (refresh) { await sleep(4000); s.send('auth-refresh', { relayJwt: await mintFor(hk, { ttlSec: 300 }) }); console.log(el(), name, 'refreshed (exp +300s)') }
  await sleep(20000 - (refresh ? 4000 : 0))
  try { await createInvite(s); console.log(el(), name, 'invite-create at ~20s: OK') } catch (e) { console.log(el(), name, 'invite-create at ~20s:', e.message.slice(0, 120)) }
  const c = await s.waitClose(70000).catch(() => null)
  console.log(el(), name, c ? `closed ${c.code} "${c.reason}"` : 'still open at ~90s'); s.ws.terminate()
}
await Promise.all([run('A(no refresh)', 'host-a.json', false), run('B(refreshed)  ', 'host-b.json', true)])
process.exit(0)
