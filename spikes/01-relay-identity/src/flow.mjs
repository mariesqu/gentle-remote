import { randomUUID } from 'node:crypto'
import { b64u32, openHostData, phoneConnect, sha256b64u } from './host-client.mjs'

// Host asks the relay for an invite for a device (control socket), returns the invite token.
export async function createInvite(s, relayDeviceId = 'dev-' + randomUUID().slice(0, 8)) {
  const reqId = randomUUID()
  s.send('invite-create', { reqId, relayDeviceId })
  const m = await s.until((f) => f.type === 'invite-created' && f.reqId === reqId || f.type === 'control-error' && f.reqId === reqId)
  if (m.type !== 'invite-created') throw new Error('invite-create failed ' + JSON.stringify(m))
  return { relayDeviceId, inviteToken: m.inviteToken, expiresAt: m.expiresAt, maxAttempts: m.maxAttempts }
}

// Phone dials with `credential`; host answers conn-open by opening the data socket. Returns the spliced pair.
export async function splice({ s, origin, credential, generation, hostId }) {
  const seen = s.frames.length
  const phoneP = phoneConnect({ origin, relayHostId: hostId, credential })
  const open = await s.until((f) => f.type === 'conn-open' && s.frames.indexOf(f) >= seen)
  const hostData = await openHostData({ origin, connId: open.connId, connTicket: open.connTicket, generation })
  const phone = await phoneP
  return { phone, hostData, open }
}

export async function install(s, { relayDeviceId, basisConnId, resumeToken, expectedCurrentHash, authorization }) {
  const reqId = randomUUID()
  s.send('device-credential-install', { v: 1, reqId, relayDeviceId, newResumeTokenHash: sha256b64u(resumeToken), ...(expectedCurrentHash ? { expectedCurrentHash } : {}), authorization: authorization ?? { mode: 'relay-basis', basisConnId } })
  return await s.until((f) => (f.type === 'device-credential-installed' || f.type === 'control-error') && (f.reqId === reqId))
}

export async function confirm(s, basisConnId) {
  const reqId = randomUUID()
  s.send('device-resume-confirm', { v: 1, reqId, basisConnId })
  return await s.until((f) => (f.type === 'device-resume-confirmed' || f.type === 'control-error') && f.reqId === reqId)
}
export { b64u32 }
