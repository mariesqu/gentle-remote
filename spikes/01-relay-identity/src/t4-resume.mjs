// Scenario 4: invite -> splice -> credential install -> (relay restart) -> resume. phase1 | phase2 | phase3
import { readFileSync, writeFileSync } from 'node:fs'
import { assign, connectControl, loadHostKey, mintFor, sha256b64u, sleep } from './host-client.mjs'
import { b64u32, confirm, createInvite, install, splice } from './flow.mjs'
const origin = process.env.RELAY_ORIGIN ?? 'http://127.0.0.1:18080'
const STATE = new URL('../work/state.json', import.meta.url).pathname
const hostKey = loadHostKey()
const out = (k, v) => console.log(k.padEnd(44), typeof v === 'string' ? v : JSON.stringify(v))
const phase = process.argv[2]
const DEVICE = process.env.DEVICE ?? 'phone-1'
if (phase === 'phase1') {
  const tok = await mintFor(hostKey)
  const a = await assign(origin, tok, hostKey.relayHostId)
  const s = await connectControl({ origin, token: tok, hostKey, epoch: a.body.assignmentEpoch, lease: a.body.lease })
  out('assign/control', { epoch: a.body.assignmentEpoch, generation: s.ack.generation })
  const inv = await createInvite(s, DEVICE)
  out('invite', { ...inv, inviteToken: inv.inviteToken.slice(0, 6) + '…' })
  const sp = await splice({ s, origin, credential: inv.inviteToken, generation: s.ack.generation, hostId: hostKey.relayHostId })
  out('phone relay-hello (invite)', sp.phone.hello)
  const resumeToken = b64u32()
  out('device-credential-install', await install(s, { relayDeviceId: DEVICE, basisConnId: sp.open.connId, resumeToken }))
  sp.phone.ws.close(); sp.hostData.close()
  writeFileSync(STATE, JSON.stringify({ resumeToken, generation: s.ack.generation, epoch: a.body.assignmentEpoch, controlResumeSecret: s.ack.controlResumeSecret }))
  await sleep(500)
  s.ws.close(); await sleep(300)
  out('state saved', STATE)
} else {
  const st = JSON.parse(readFileSync(STATE, 'utf8'))
  const tok = await mintFor(hostKey)
  // After a relay restart the host re-asks for an assignment (reconnect hint) then reconnects with previousGeneration.
  const a = await assign(origin, tok, hostKey.relayHostId, true)
  out('assign(reconnect=true)', { status: a.status, epoch: a.body?.assignmentEpoch })
  const s = await connectControl({ origin, token: tok, hostKey, epoch: a.body.assignmentEpoch, lease: a.body.lease, previousGeneration: st.generation, controlResumeSecret: process.env.STALE === '1' ? st.controlResumeSecret : undefined }).catch((e) => { out('control after restart FAILED', e.message + (e.transcriptMismatch ? ' (stale controlResumeSecret => relay answers resumeRequested=false)' : '')); process.exit(0) })
  out('control after restart', { generation: s.ack.generation, previousGeneration: st.generation })
  const sp = await splice({ s, origin, credential: st.resumeToken, generation: s.ack.generation, hostId: hostKey.relayHostId })
  out('phone relay-hello (resume)', sp.phone.hello)
  if (phase === 'phase3') {
    sp.phone.ws.close(); sp.hostData.close(); await sleep(300)
    const g = await splice({ s, origin, credential: st.oldToken, generation: s.ack.generation, hostId: hostKey.relayHostId })
    out('phase3 old (v1) token after 2nd restart', g.phone.hello)
    process.exit(0)
  }
  out('device-resume-confirm', await confirm(s, sp.open.connId))
  // Rotate: install v2 over v1 using the resume connection as basis; old token must then be 'grace'
  const t2 = b64u32()
  const rot = await install(s, { relayDeviceId: DEVICE, resumeToken: t2, expectedCurrentHash: sha256b64u(st.resumeToken), authorization: { mode: 'authenticated-direct', directAuthId: 'direct-' + Date.now() } })
  out('rotate install v2 (authenticated-direct)', rot)
  sp.phone.ws.close(); sp.hostData.close(); await sleep(300)
  const sp2 = await splice({ s, origin, credential: st.resumeToken, generation: s.ack.generation, hostId: hostKey.relayHostId })
  out('old token after rotation', sp2.phone.hello)
  sp2.phone.ws.close(); sp2.hostData.close(); await sleep(300)
  if (rot.type === 'device-credential-installed') writeFileSync(STATE, JSON.stringify({ ...st, resumeToken: t2, oldToken: st.resumeToken, generation: s.ack.generation }))
  s.ws.close()
}
process.exit(0)
