// Minimal ES256 issuer: keygen | serve (static JWKS on loopback) | mint (token CLI).
// Claims are exactly what cloud/apps/relay/src/authentication/relay-token-verifier.ts requires.
import { createServer } from 'node:http'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { exportJWK, generateKeyPair, importJWK, SignJWT, calculateJwkThumbprint } from 'jose'

const here = dirname(fileURLToPath(import.meta.url))
export const KEYS_DIR = resolve(here, '../keys')
export const ISSUER_ORIGIN = process.env.SPIKE_ISSUER_ORIGIN ?? 'http://127.0.0.1:18081'
export const AUDIENCE = 'orca-relay'
const PRIV = `${KEYS_DIR}/issuer-private.jwk.json`
const PUB = `${KEYS_DIR}/issuer-public.jwks.json`

export async function keygen() {
  if (existsSync(PRIV)) return false
  mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 })
  const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true })
  const pub = await exportJWK(publicKey)
  const kid = await calculateJwkThumbprint(pub)
  writeFileSync(PRIV, JSON.stringify({ ...(await exportJWK(privateKey)), kid, alg: 'ES256' }), { mode: 0o600 })
  writeFileSync(PUB, JSON.stringify({ keys: [{ ...pub, kid, alg: 'ES256', use: 'sig' }] }))
  return true
}

export function relayHostIdFor(hostPublicKey) {
  return createHash('sha256').update(hostPublicKey).digest('base64url').slice(0, 16)
}

// claims: { sub, prof, org?, relayHostId }; ttlSec default 300 (RELAY_PROTOCOL_LIMITS.relayTokenTtlMs)
export async function mint(claims, { ttlSec = 300, issuer = ISSUER_ORIGIN, audience = AUDIENCE, expAbs } = {}) {
  const jwk = JSON.parse(readFileSync(PRIV, 'utf8'))
  const key = await importJWK(jwk, 'ES256')
  const body = { prof: claims.prof, relayHostId: claims.relayHostId, purpose: 'host-control' }
  if (claims.org) body.org = claims.org
  const jwt = new SignJWT(body)
    .setProtectedHeader({ alg: 'ES256', kid: jwk.kid })
    .setSubject(claims.sub)
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt()
  jwt.setExpirationTime(expAbs ?? Math.floor(Date.now() / 1000) + ttlSec)
  return await jwt.sign(key)
}

export function serve(port = 18081) {
  const jwks = readFileSync(PUB, 'utf8')
  const server = createServer((req, res) => {
    if (req.url === '/jwks.json') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'public, max-age=300' })
      res.end(jwks)
    } else {
      res.writeHead(404).end()
    }
  })
  server.listen(port, '127.0.0.1')
  return server
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [cmd, ...rest] = process.argv.slice(2)
  const arg = (n) => { const i = rest.indexOf(`--${n}`); return i < 0 ? undefined : rest[i + 1] }
  if (cmd === 'keygen') console.log((await keygen()) ? 'generated' : 'exists', KEYS_DIR)
  else if (cmd === 'serve') { serve(Number(arg('port') ?? 18081)); console.error(`JWKS on ${ISSUER_ORIGIN}/jwks.json`) }
  else if (cmd === 'mint') {
    const hostId = arg('host-id')
    if (!hostId) throw new Error('--host-id required')
    console.log(await mint({ sub: arg('sub') ?? 'spike-user', prof: arg('prof') ?? 'spike-profile', org: arg('org'), relayHostId: hostId }, { ttlSec: Number(arg('ttl') ?? 300) }))
  } else { console.error('usage: issuer.mjs keygen | serve [--port] | mint --host-id ID [--sub --prof --org --ttl]'); process.exit(2) }
}
