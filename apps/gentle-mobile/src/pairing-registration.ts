import AsyncStorage from '@react-native-async-storage/async-storage'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { decodeCanonicalBase64Bytes, encodeBase64Bytes } from '@orca-mobile/src/transport/encryption/base64-byte-codec'
import { getRandomBytes } from 'expo-crypto'
import { z } from 'zod'
import { connectionProof, keystore, keystoreErrorCode } from './keystore'
import { connectPairing } from './pairing-transport'
import { clearPendingAlias } from './pending-alias'
import { removePin } from './pin-store'
import { removeResumeToken, resumeTokenSchema, storeResumeToken } from './resume-credential'

class RegistrationError extends Error {}
// An explicit `unauthorized` frame: the only proof, after `register` is sent, that nothing was committed.
class Refused extends RegistrationError {}

// Transport errors carry only locally defined messages (offer, relay, admission, timeout, close).
const transportErrors = new WeakSet<object>()
async function viaTransport<T>(run: () => T | Promise<T>): Promise<T> {
  try { return await run() } catch (error) {
    if (typeof error === 'object' && error !== null) transportErrors.add(error)
    throw error
  }
}

const slots = ['conn', 'approve'] as const
type Slot = typeof slots[number]
const storageKey = (slot: Slot) => `gentle-pairing-pending-${slot}`
const pending = (slot: Slot) => ({
  getItem: () => AsyncStorage.getItem(storageKey(slot)),
  removeItem: () => AsyncStorage.removeItem(storageKey(slot)),
  // Every deletion of a pairing key (an abandoned attempt, launch recovery) also drops a token held
  // under that alias. Best effort: a secure-store failure must not keep the key from being deleted.
  deleteKey: async (alias: string) => {
    const token = alias.startsWith('gr-conn-')
      ? Promise.all([removeResumeToken(alias), removePin(alias)]).catch(() => {}) : undefined
    try { await keystore.delete(alias) } finally { await token }
  },
  publicKey: (alias: string) => keystore.publicKey(alias),
})
let busy = false

type Phase = 'pre' | 'post-pending'
// Plain alias = pre-pending; JSON once the host has replied `pending` and may commit at any time.
function parseSlot(raw: string | null): { alias: string; phase: Phase } | null {
  if (raw === null) return null
  try {
    const slot = z.object({ alias: z.string(), phase: z.literal('post-pending') }).parse(JSON.parse(raw))
    return { alias: slot.alias, phase: slot.phase }
  } catch { return { alias: raw, phase: 'pre' } }
}

// Either side of a record may be absent (an adopted one-sided attempt); both are protected from
// deletion. A reconnect promotes an `unconfirmed` record once the device proof passes (reconnect-session).
// What a reconnect dials, kept from the offer at pairing: no secret (the resume token is in the secure
// store). Absent on records written before reconnect existed; those phones must re-pair.
// Exactly what the pinned Orca offer schema requires of a relay offer (PAIRING_RELAY_OFFER_FIELDS and
// isCanonicalBase64Key): a canonical https origin (no path or trailing slash), a 16-character relay host
// id and a canonical padded 32-byte key. Orca has no http or ws form, so there is none to accept here.
const canonicalHttpsOrigin = z.string().refine(value => {
  try { const url = new URL(value); return url.protocol === 'https:' && value === url.origin } catch { return false }
})
const hostDial = z.strictObject({
  cellUrl: canonicalHttpsOrigin, directorUrl: canonicalHttpsOrigin,
  relayHostId: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
  hostKeyB64: z.string().regex(/^[A-Za-z0-9+/]{43}=$/),
})
/** The dial data when it passes the loader's schema, else undefined: a record must never be written
 * with host data that its own load would reject (that would quarantine the whole marker). */
export function validHost(host: unknown): PairedRecord['host'] {
  const parsed = hostDial.safeParse(host)
  return parsed.success ? parsed.data : undefined
}
const record = z.object({
  conn: z.string().optional(), approve: z.string().optional(), state: z.enum(['activated', 'unconfirmed', 'revoked']),
  head: z.object({ counter: z.number(), digest: z.string() }).optional(),
  host: hostDial.optional(),
})
export type PairedRecord = z.infer<typeof record>
const aliasesOf = (records: PairedRecord[]) => records.flatMap(r => [r.conn, r.approve]).filter(a => a !== undefined)
// An unreadable or unknown-version marker is copied (appended) to the quarantine key BEFORE the reset;
// if that copy fails nothing is reset. Every alias named anywhere in it stays protected as `unconfirmed`.
export async function loadRecords(): Promise<PairedRecord[]> {
  const raw = await AsyncStorage.getItem(PAIRED_KEY)
  if (raw === null) return []
  try { return z.object({ v: z.literal(1), records: z.array(record) }).parse(JSON.parse(raw)).records } catch { /* quarantine */ }
  await AsyncStorage.setItem(QUARANTINE_KEY, `${await AsyncStorage.getItem(QUARANTINE_KEY) ?? ''}${raw}\n`)
  const fresh: PairedRecord[] = [...new Set(raw.match(/gr-(?:conn|approve)-[0-9a-f]{32}/g) ?? [])]
    .map(alias => ({ [alias.startsWith('gr-conn-') ? 'conn' : 'approve']: alias, state: 'unconfirmed' as const }))
  await AsyncStorage.setItem(PAIRED_KEY, JSON.stringify({ v: 1, records: fresh }))
  return fresh
}
// Every read-modify-write of the marker runs here, one at a time, so two writers cannot lose each other's change.
let writes: Promise<unknown> = Promise.resolve()
function queued<T>(task: () => Promise<T>): Promise<T> {
  const run = writes.then(task)
  writes = run.then(() => {}, () => {})
  return run
}
async function addRecord(entry: PairedRecord) {
  await queued(async () => {
    await AsyncStorage.setItem(PAIRED_KEY, JSON.stringify({ v: 1, records: [...await loadRecords(), entry] }))
  })
}

/** Change fields of the record that owns connection alias `conn`, leaving every other record as it was.
 * Throws when no record has that alias. */
export async function updateRecord(conn: string, patch: Partial<Omit<PairedRecord, 'conn' | 'approve'>>): Promise<void> {
  await queued(async () => {
    const records = await loadRecords()
    if (!records.some(r => r.conn === conn)) throw new RegistrationError('No paired record for this connection')
    await AsyncStorage.setItem(PAIRED_KEY, JSON.stringify({
      v: 1, records: records.map(r => (r.conn === conn ? { ...r, ...patch } : r)),
    }))
  })
}

/** Drop the record that owns connection alias `conn` from the marker, leaving every other record as it was,
 * after clearing any pending pairing slot that still names its connection or approval alias.
 * Returns the removed record, or undefined when there was none (not an error: forgetting is idempotent). */
export async function removeRecord(conn: string): Promise<PairedRecord | undefined> {
  return queued(async () => {
    const records = await loadRecords()
    const gone = records.find(r => r.conn === conn)
    // A pairing whose `keep` wrote the record but could not clear its slots leaves them naming these aliases;
    // `adoptPostPending` would record them again as an unconfirmed Mac with deleted keys. A failure here
    // leaves the record in place, so the caller can retry.
    const named = [conn, gone?.approve]
    await Promise.all(slots.map(async slot => {
      const found = parseSlot(await AsyncStorage.getItem(storageKey(slot)))
      if (found && named.includes(found.alias)) await AsyncStorage.removeItem(storageKey(slot))
    }))
    if (!gone) return undefined
    await AsyncStorage.setItem(PAIRED_KEY, JSON.stringify({ v: 1, records: records.filter(r => r !== gone) }))
    return gone
  })
}

// Launch recovery keeps post-pending keys: the host may already have committed them.
// Pre-pending slots are deleted regardless of the marker; an unreadable marker only fails the result.
async function cleanupPairingAliases(): Promise<boolean> {
  let kept: string[] = [], readable = true
  try { kept = aliasesOf(await loadRecords()) } catch { readable = false }
  const results = await Promise.allSettled(slots.map(async slot => {
    const deps = pending(slot)
    const found = parseSlot(await deps.getItem())
    if (found === null) return true
    const { alias, phase } = found
    if (kept.includes(alias)) {
      await deps.removeItem()
      return true
    }
    if (phase === 'post-pending') return true
    if (!new RegExp(`^gr-${slot}-[0-9a-f]{32}$`).test(alias)) {
      await deps.removeItem()
      return false
    }
    await clearPendingAlias(deps, alias)
    return true
  }))
  return readable && results.every(result => result.status === 'fulfilled' && result.value)
}

// Before any new key: record post-pending slots of an earlier attempt (killed, or its record write
// failed) as unconfirmed, then free the slots. Never overwrite or delete them.
async function adoptPostPending() {
  try {
    const kept = aliasesOf(await loadRecords())
    const found = await Promise.all(slots.map(async slot => ({ slot, found: parseSlot(await pending(slot).getItem()) })))
    const post = found.filter(({ found }) => found?.phase === 'post-pending')
    const orphans = post.filter(({ found }) => !kept.includes(found!.alias))
    if (orphans.length) {
      await addRecord({ ...Object.fromEntries(post.map(({ slot, found }) => [slot, found!.alias])), state: 'unconfirmed' })
    }
    await Promise.all(post.map(({ slot }) => pending(slot).removeItem()))
  } catch { throw new RegistrationError('Earlier pairing keys could not be recorded; restart the app and try again') }
}

// Delete only the keys this attempt generated, and only slots still naming them.
async function deleteOwn(own: string[]): Promise<boolean> {
  const results = await Promise.allSettled(own.map(async alias => {
    const deps = pending(alias.startsWith('gr-conn-') ? 'conn' : 'approve')
    await clearPendingAlias({ ...deps, removeItem: async () => {
      if (parseSlot(await deps.getItem())?.alias === alias) await deps.removeItem()
    } }, alias)
  }))
  return results.every(result => result.status === 'fulfilled')
}

/** At app launch, clear any attempt that never became an activated pairing. */
export async function recoverPairingAliases(): Promise<boolean> {
  if (busy) return false
  busy = true
  try { return await cleanupPairingAliases() } finally { busy = false }
}

async function generateAttested(slot: Slot, challenge: string, own: string[]) {
  const alias = `gr-${slot}-${bytesToHex(getRandomBytes(16))}`
  own.push(alias)
  const deps = pending(slot)
  if (await deps.publicKey(alias) !== null) throw new RegistrationError('ERR_ALIAS_EXISTS')
  await AsyncStorage.setItem(storageKey(slot), alias)
  try {
    const key = slot === 'conn' ? await keystore.generateConnection(alias, challenge)
      : await keystore.generateApproval(alias, challenge)
    return { alias, spki_der: key.spki, chain_der: key.attestationChain }
  } catch (error) {
    // A duplicate refusal never transfers ownership of a pre-existing key.
    if (keystoreErrorCode(error) === 'ERR_ALIAS_EXISTS') await deps.removeItem()
    throw error
  }
}

function bytes32(value: string): Uint8Array {
  const bytes = value.length === 44 ? decodeCanonicalBase64Bytes(value) : null
  if (bytes?.length !== 32) throw new RegistrationError('Invalid pairing reply')
  return bytes
}

const info = z.object({ versions: z.array(z.string()) })
const challenge = z.strictObject({ challenge: z.string() })
const bound = z.strictObject({ status: z.literal('connection_bound') })
const registered = z.strictObject({ status: z.literal('pending'), fingerprint: z.string().regex(/^[0-9a-f]{4}( [0-9a-f]{4}){15}$/) })
const refusal = z.strictObject({ error: z.literal('unauthorized') })
const activated = z.strictObject({ result: z.strictObject({
  status: z.literal('activated'),
  head: z.strictObject({ counter: z.number().int().nonnegative(), digest: z.string().regex(/^[0-9a-f]{64}$/) }),
  // Provisional (PROTOCOL.md): absent when the host could not install the relay reconnect credential.
  resume_token: resumeTokenSchema.optional(),
}) })
// Covers local consent plus the passphrase; not capped by the offer's validity (the invite is spent).
const CONFIRM_TIMEOUT_MS = 5 * 60_000
// Versioned list of records: aliases and head only, no key material. Never overwritten; launch
// recovery never deletes an alias that appears in any record. The registry pin lives in pin-store.
const PAIRED_KEY = 'gentle-pairing-paired'
const QUARANTINE_KEY = `${PAIRED_KEY}.quarantine`

const UNCONFIRMED = 'Not confirmed — check the host; if it shows `Committed registry head`, the phone is paired. Otherwise re-pair.'

type Aliases = { conn: string; approve: string }
// Marker first; the slots are cleared only after it is durable, so a double failure keeps the keys.
async function keep(aliases: Aliases, state: PairedRecord['state'], head?: PairedRecord['head'], host?: PairedRecord['host']) {
  try {
    // A dial that fails the schema is left out: the phone stays activated but must re-pair to reconnect.
    const dial = validHost(host)
    await addRecord({ ...aliases, state, ...(head && { head }), ...(dial && { host: dial }) })
    await Promise.all(slots.map(slot => pending(slot).removeItem()))
    return true
  } catch { return false }
}
type Outcome = 'activated' | 'unconfirmed'
// `reconnect`: a relay resume token was received and stored, so the phone can reconnect later.
type Result = { outcome: Outcome; reconnect: boolean }
async function keepUnconfirmed(aliases: Aliases, showStatus: (status: string) => void): Promise<Result> {
  showStatus(UNCONFIRMED + (await keep(aliases, 'unconfirmed') ? '' : ' (local record failed; keys kept)'))
  return { outcome: 'unconfirmed', reconnect: false }
}
const RECONNECT_UNAVAILABLE = '; reconnect unavailable, re-pair later'

// From the moment `register` is sent the host may commit at any time, so only an explicit refusal
// deletes the keys. A close, timeout, transport error or malformed frame is ambiguous: keep both keys,
// recorded as `unconfirmed`. The phone sends nothing here: a closed socket tells the host to refuse.
async function confirmActivation(
  channel: Awaited<ReturnType<typeof connectPairing>>, aliases: Aliases,
  timeoutMs: number, showStatus: (status: string) => void, fingerprint: string,
): Promise<Result> {
  const unconfirmed = () => keepUnconfirmed(aliases, showStatus)
  let reply: unknown
  try {
    // Replaces the `pending` status, so it must keep the fingerprint the operator compares on the host.
    showStatus(`awaiting host confirmation (fingerprint ${fingerprint})`)
    reply = await viaTransport(() => channel.receive(timeoutMs))
  } catch {
    return unconfirmed()
  }
  if (refusal.safeParse(reply).success) throw new Refused('Host refused activation')
  const result = activated.safeParse(reply)
  if (!result.success) return unconfirmed()
  const { head, resume_token } = result.data.result
  // The token goes to the secure store before the marker, so an `activated` record never lacks a
  // token the host sent. A failed store is not a failed pairing: the host already committed.
  const reconnect = resume_token !== undefined && validHost(channel.host) !== undefined
    && await storeResumeToken(aliases.conn, resume_token).then(() => true, () => false)
  const note = reconnect ? '' : RECONNECT_UNAVAILABLE
  showStatus(await keep(aliases, 'activated', head, channel.host)
    ? `activated (head ${head.counter}, digest ${head.digest.slice(0, 8)})${note}`
    : `activated (local record failed; keys kept)${note}`)
  return { outcome: 'activated', reconnect }
}

export async function pairWithHost(
  code: string, label: string, showStatus: (status: string) => void = () => {},
  options?: Parameters<typeof connectPairing>[1],
): Promise<{ fingerprint: string | null } & Result> {
  if (busy) throw new RegistrationError('Pairing already in progress')
  busy = true
  let session: Awaited<ReturnType<typeof connectPairing>> | undefined
  let ownsAttempt = false
  const own: string[] = []
  // True once `register` may reach the host: from then on keys are deleted only after an explicit refusal.
  let committable = false
  let aliases: Aliases | undefined
  let fingerprint: string | null = null // null: no valid `pending` reply was parsed
  try {
    await adoptPostPending()
    if ((await Promise.all(slots.map(slot => pending(slot).getItem()))).some(raw => parseSlot(raw)?.phase === 'pre')) {
      throw new RegistrationError('Restart the app to clear pending pairing keys')
    }
    session = await viaTransport(() => connectPairing(code, options))
    ownsAttempt = true
    showStatus('admitted')
    const channel = session
    async function call<T>(schema: z.ZodType<T>, request: unknown): Promise<T> {
      const reply = await viaTransport(async () => { channel.send(request); return channel.receive() })
      if (refusal.safeParse(reply).success) throw new Refused('Host refused key registration')
      const parsed = z.strictObject({ result: schema }).safeParse(reply)
      if (!parsed.success) throw new RegistrationError('Invalid pairing reply')
      return parsed.data.result
    }
    const register = <T>(schema: z.ZodType<T>, params: object) =>
      call(schema, { method: 'device.registerApprovalKey', params })

    // The host ignores pending host.info params. Its head is not a phone pin.
    const { versions } = await call(info, { method: 'host.info' })
    if (!versions.includes('pairing-provisional-1')) throw new RegistrationError('Unsupported pairing protocol')
    const transcriptHash = bytes32(channel.transcriptHash)
    const connectionChallenge = bytesToHex(bytes32((await register(challenge, { op: 'connection_challenge' })).challenge))
    const { alias, ...connection } = await generateAttested('conn', connectionChallenge, own)
    const proof_der = encodeBase64Bytes(hexToBytes(await connectionProof(alias, transcriptHash)))
    await register(bound, { op: 'bind_connection', ...connection, proof_der })
    showStatus('connection_bound')

    const approvalChallenge = bytesToHex(bytes32((await register(challenge, { op: 'challenge' })).challenge))
    if (approvalChallenge === connectionChallenge) throw new RegistrationError('Invalid pairing reply')
    const approval = await generateAttested('approve', approvalChallenge, own)
    aliases = { conn: alias, approve: approval.alias }
    // Protect both slots durably BEFORE `register`: if this write fails, `register` is never sent.
    const protectedAliases = aliases
    await Promise.all(slots.map(slot => AsyncStorage.setItem(
      storageKey(slot), JSON.stringify({ alias: protectedAliases[slot], phase: 'post-pending' }))))
    committable = true
    ;({ fingerprint } = await register(registered, {
      op: 'register', algorithm: 'ecdsa-p256', spki_der: approval.spki_der, chain_der: approval.chain_der, label,
    }))
    showStatus(`pending (fingerprint ${fingerprint})`)
    return { fingerprint, ...await confirmActivation(channel, aliases, options?.confirmTimeoutMs ?? CONFIRM_TIMEOUT_MS, showStatus, fingerprint) }
  } catch (error) {
    session?.close()
    if (committable && aliases && !(error instanceof Refused)) {
      // Even a malformed `pending` reply does not prove the host refused: keep the keys.
      return { fingerprint, ...await keepUnconfirmed(aliases, showStatus) }
    }
    if (aliases) {
      // Provably not committed (explicit refusal, or `register` never sent after a partial protect
      // write): make both slots deletable again so cleanup can finish after a failure. Best effort.
      const plain = aliases
      await Promise.allSettled(slots.map(slot => AsyncStorage.setItem(storageKey(slot), plain[slot])))
    }
    if (ownsAttempt && !await deleteOwn(own)) {
      throw new RegistrationError('Restart the app to clear pending pairing keys')
    }
    // Surface only locally defined messages, never peer or provider exception details.
    throw error instanceof RegistrationError || (typeof error === 'object' && error !== null && transportErrors.has(error)) ? error : new RegistrationError(keystoreErrorCode(error))
  } finally {
    session?.close()
    busy = false
  }
}
