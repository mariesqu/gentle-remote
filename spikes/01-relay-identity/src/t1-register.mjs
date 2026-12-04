// Scenario 1: first-time host registers against the unmodified relay with our issuer.
import { assign, connectControl, loadHostKey, mintFor, sleep } from './host-client.mjs'
const origin = process.env.RELAY_ORIGIN ?? 'http://127.0.0.1:18080'
const hostKey = loadHostKey()
const out = (k, v) => console.log(k.padEnd(34), typeof v === 'string' ? v : JSON.stringify(v))
out('relayHostId', hostKey.relayHostId)
const tok = await mintFor(hostKey)
const a = await assign(origin, tok, hostKey.relayHostId)
out('POST /v1/assign', { status: a.status, cellUrl: a.body?.cellUrl, assignmentEpoch: a.body?.assignmentEpoch, lease: a.body?.lease ? a.body.lease.slice(0, 20) + '…' : undefined })
const s = await connectControl({ origin: a.body.cellUrl, token: tok, hostKey, epoch: a.body.assignmentEpoch, lease: a.body.lease })
out('host-hello-ack', { generation: s.ack.generation, activeConnIds: s.ack.activeConnIds, pendingConns: s.ack.pendingConns, leaseExpiresAt: new Date(s.ack.leaseExpiresAt).toISOString() })
out('frames so far', s.frames.map((f) => f.type))
// Relay pings every 15 s; first ping arrives within 15 s. Host auto-pongs.
const ping = await s.until((m) => m.type === 'ping', 20000)
out('first ping frame', ping)
await sleep(500)
out('pongs sent', s.pongs)
// auth-refresh with a later exp and identical identity claims
const tok2 = await mintFor(hostKey, { ttlSec: 600 })
s.send('auth-refresh', { relayJwt: tok2 })
await sleep(1500)
out('socket open after refresh', s.closed ? s.closed : 'yes')
// Refresh with a different identity (sub) must close 4401.
const bad = await mintFor(hostKey, { ttlSec: 900 }, { sub: 'someone-else' })
s.send('auth-refresh', { relayJwt: bad })
out('refresh w/ changed sub closes', await s.waitClose(5000))
