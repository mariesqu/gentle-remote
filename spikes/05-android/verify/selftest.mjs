// Self-test of verify.mjs plumbing with a Node-generated P-256 key (NOT device evidence). Writes a fake log to a temp dir.
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spike5-selftest-'))
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const msg = Buffer.from('selftest message')
const sig = crypto.sign('sha256', msg, { key: privateKey, dsaEncoding: 'der' })
const log = path.join(dir, 'log')
fs.writeFileSync(log, [
  `PUBKEY_SPKI_B64=${publicKey.export({ type: 'spki', format: 'der' }).toString('base64')}`,
  `MSG_UTF8_B64=${msg.toString('base64')}`,
  `SIG_DER_B64=${sig.toString('base64')}`
].join('\n'))
const r = spawnSync('node', [path.join(path.dirname(new URL(import.meta.url).pathname), 'verify.mjs'), log, 'PUBKEY_SPKI_B64'], { encoding: 'utf8' })
console.log(r.stdout.trim(), 'exit', r.status)
fs.rmSync(dir, { recursive: true, force: true })
