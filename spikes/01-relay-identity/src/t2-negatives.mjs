// Scenario 2: token negatives + relayOrigin behaviour.
import { SignJWT, generateKeyPair } from 'jose'
import { assign, connectControl, loadHostKey, mintFor } from './host-client.mjs'
import { mint } from './issuer.mjs'
const origin = process.env.RELAY_ORIGIN ?? 'http://127.0.0.1:18080'
const hostKey = loadHostKey()
const out = (k, v) => console.log(k.padEnd(40), typeof v === 'string' ? v : JSON.stringify(v))
const tryUpgrade = async (label, token) => {
  const a = await assign(origin, token, hostKey.relayHostId)
  let u
  try { const c = await connectControl({ origin, token, hostKey, epoch: 1 }); u = 'ACCEPTED'; c.ws.close() } catch (e) { u = e.httpStatus ? `HTTP ${e.httpStatus}` : e.message }
  out(label, { assign: a.status, upgrade: u })
}
await tryUpgrade('valid', await mintFor(hostKey))
await tryUpgrade('wrong audience', await mint({ sub: 's', prof: 'p', relayHostId: hostKey.relayHostId }, { audience: 'other' }))
await tryUpgrade('wrong issuer', await mint({ sub: 's', prof: 'p', relayHostId: hostKey.relayHostId }, { issuer: 'http://127.0.0.1:9' }))
await tryUpgrade('expired', await mint({ sub: 's', prof: 'p', relayHostId: hostKey.relayHostId }, { expAbs: Math.floor(Date.now() / 1000) - 10 }))
const { privateKey } = await generateKeyPair('ES256')
await tryUpgrade('unknown signing key (same kid)', await new SignJWT({ prof: 'p', relayHostId: hostKey.relayHostId, purpose: 'host-control' }).setProtectedHeader({ alg: 'ES256', kid: JSON.parse((await import('node:fs')).readFileSync(new URL('../keys/issuer-public.jwks.json', import.meta.url))).keys[0].kid }).setSubject('s').setIssuer('http://127.0.0.1:18081').setAudience('orca-relay').setExpirationTime('5m').sign(privateKey))
await tryUpgrade('wrong purpose', await new SignJWT({ prof: 'p', relayHostId: hostKey.relayHostId, purpose: 'other' }).setProtectedHeader({ alg: 'ES256' }).setSubject('s').sign((await generateKeyPair('ES256')).privateKey))
// relayHostId mismatch: token for another host id, hello for ours
const other = await mint({ sub: 's', prof: 'p', relayHostId: 'AAAAAAAAAAAAAAAA' })
try { const c = await connectControl({ origin, token: other, hostKey, epoch: 1 }); out('token relayHostId != hello key', 'ACCEPTED'); c.ws.close() } catch (e) { out('token relayHostId != hello key', e.message) }

process.exit(0)
