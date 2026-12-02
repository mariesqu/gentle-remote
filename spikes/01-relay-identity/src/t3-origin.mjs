// Scenario 3: relayOrigin. Host-side check (as in the pinned desktop host) is exact string equality of the
// transcript's relayOrigin (= relay ORCA_RELAY_PUBLIC_URL) with the origin the host dialled (= cellUrl from /v1/assign = ORCA_RELAY_CELL_URL).
import { assign, connectControl, loadHostKey, mintFor } from './host-client.mjs'
const hostKey = loadHostKey()
const out = (k, v) => console.log(k.padEnd(52), typeof v === 'string' ? v : JSON.stringify(v))
const tok = await mintFor(hostKey)
const run = async (label, dialOrigin, expectOrigin, lease) => {
  try { const c = await connectControl({ origin: dialOrigin, expectOrigin, token: tok, hostKey, epoch: 1, lease }); out(label, 'ACTIVE (gen ' + c.ack.generation + ')'); c.ws.close() }
  catch (e) { out(label, e.transcriptMismatch ? 'HOST REJECTS: relayOrigin mismatch' : e.message); e.ws?.close() }
}
// A: dial via a different hostname than the relay's configured public URL (same relay, host expects what it dialled)
await run('A dial localhost:18080 (public=127.0.0.1:18080)', 'http://localhost:18080', 'http://localhost:18080')
// B: same dial, host expects configured origin (what a host with a pinned origin would do)
await run('B dial localhost, host expects 127.0.0.1 origin', 'http://localhost:18080', 'http://127.0.0.1:18080')
// C: relay on 18091 configured PUBLIC_URL=http://127.0.0.1:18090 (wrong), CELL_URL=its own address
if (process.env.MISCONFIGURED === '1') {
  const a = await assign('http://127.0.0.1:18091', tok, hostKey.relayHostId)
  out('C assign on misconfigured relay', { status: a.status, cellUrl: a.body?.cellUrl })
  await run('C dial cellUrl from assign (transcript=PUBLIC_URL)', a.body.cellUrl, a.body.cellUrl, a.body.lease)
}
process.exit(0)
