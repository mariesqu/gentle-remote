import AsyncStorage from '@react-native-async-storage/async-storage'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { getRandomBytes } from 'expo-crypto'
import { Platform } from 'react-native'
import { normalizeLowS, P256_SPKI_PREFIX, verifyConnectionProof } from './connection-proof'
import { connectionProof, keystore, keystoreErrorCode, type KeyPolicy, type KeyProfile } from './keystore'
import { checkPendingGeneration, recoverPendingAlias } from './pending-alias'

const tag = 'GentleKeystore self-check'
const pendingOrdinaryAlias = 'gentle.selfcheck.pendingOrdinaryAlias'
let inFlight: Promise<string> | undefined

const proofChallenge = 'a5'.repeat(32)
const proofTranscriptHash = new Uint8Array(32).fill(0x5a)

function spkiHex(base64: string): string {
  return bytesToHex(Uint8Array.from(atob(base64), ch => ch.charCodeAt(0)))
}

function isP256Spki(base64: string): boolean {
  let hex: string
  try {
    hex = spkiHex(base64)
  } catch {
    return false
  }
  return hex.length === 91 * 2 && hex.startsWith(P256_SPKI_PREFIX)
}

function hasExpectedPolicy(profile: KeyProfile, policy: KeyPolicy | null): boolean {
  if (!policy) return false
  if (profile === 'connection') {
    // The platform, not the module under test, decides whether the unlock requirement must be
    // readable: never at API 35 or lower, always at API 37 or higher. API 36 covers both 36.0
    // (unreadable) and 36.1 (readable), which JS cannot tell apart, so only there the module's
    // own readability report selects the expectation.
    const api = typeof Platform.Version === 'number' ? Platform.Version : Number(Platform.Version)
    const readable = api >= 37 ? true : api <= 35 ? false : policy.unlockedDeviceRequiredReadable
    if (policy.unlockedDeviceRequiredReadable !== readable) return false
    return policy.userAuthenticationRequired === false &&
      (readable ? policy.unlockedDeviceRequired === false : policy.unlockedDeviceRequired === null)
  }
  return policy.userAuthenticationRequired === true &&
    policy.userAuthenticationValidityDurationSeconds === 0 &&
    policy.authenticators.includes('biometric-strong') &&
    policy.authenticators.includes('device-credential') &&
    !policy.authenticators.includes('unknown') &&
    // Credential fallback stays valid after a new fingerprint, so enrollment must not invalidate.
    policy.invalidatedByBiometricEnrollment === false
}

function rejectsReserved(operation: Promise<unknown>): Promise<boolean> {
  return operation.then(() => false, error => keystoreErrorCode(error) === 'ERR_ALIAS_RESERVED')
}

const pendingAliasDeps = {
  getItem: () => AsyncStorage.getItem(pendingOrdinaryAlias),
  removeItem: () => AsyncStorage.removeItem(pendingOrdinaryAlias),
  deleteKey: (alias: string) => keystore.delete(alias),
  publicKey: (alias: string) => keystore.publicKey(alias),
}

// The ordinary API must meet the same bar as the debug entry points: on a refusing device the same
// refusal and no key left, otherwise a hardware P-256 key with a consistent level and the policy.
async function checkOrdinaryLifecycle(profile: KeyProfile, expectedRefusal?: string): Promise<boolean> {
  try {
    // Do not overwrite an alias left pending by an earlier profile.
    if (await AsyncStorage.getItem(pendingOrdinaryAlias) !== null) return false
    const suffix = Array.from(getRandomBytes(16), byte => byte.toString(16).padStart(2, '0')).join('')
    const alias = `gentle-ordinary-check-${profile}-${suffix}`
    if (await keystore.publicKey(alias) !== null) return false
    await AsyncStorage.setItem(pendingOrdinaryAlias, alias)
    return await checkPendingGeneration(pendingAliasDeps, alias,
      () => keystore.generate(profile, alias),
      async ({ spki, securityLevel }) => expectedRefusal === undefined &&
        !!spki && isP256Spki(spki) && await keystore.publicKey(alias) === spki &&
        (securityLevel === 'tee' || securityLevel === 'strongbox') &&
        await keystore.securityLevel(alias) === securityLevel &&
        hasExpectedPolicy(profile, await keystore.policy(alias)),
      async error => expectedRefusal !== undefined && keystoreErrorCode(error) === expectedRefusal &&
        await keystore.publicKey(alias) === null && await keystore.securityLevel(alias) === null,
    )
  } catch {
    return false
  }
}

async function checkProfile(profile: KeyProfile): Promise<string> {
  // Reserved for this debug-only check. Never use these aliases for production keys.
  const alias = `gentle-selfcheck-${profile}`
  const probeAlias = `gentle-policy-probe-${profile}`
  const checkAbsent = async () => {
    if (await keystore.publicKey(alias) !== null || await keystore.securityLevel(alias) !== null) {
      throw new Error('Key remains after deletion or refusal')
    }
  }

  await keystore.debugSelfCheckDelete(profile)
  await checkAbsent()
  // Both reserved namespaces must refuse ordinary writes on every device, hardware or not, so the
  // reservation is asserted here rather than only on the emulator-only probe path.
  if (!await rejectsReserved(keystore.generate(profile, alias)) ||
      !await rejectsReserved(keystore.delete(alias)) ||
      !await rejectsReserved(keystore.generate(profile, probeAlias)) ||
      !await rejectsReserved(keystore.delete(probeAlias))) {
    return 'FAIL(reserved)'
  }
  let generated
  try {
    generated = await keystore.debugSelfCheckGenerate(profile)
  } catch (error) {
    const code = keystoreErrorCode(error)
    if (code === 'ERR_SOFTWARE_ONLY' || (profile === 'approval' && code === 'ERR_NO_SECURE_LOCK')) {
      await checkAbsent()
      return await checkOrdinaryLifecycle(profile, code) ? code : 'FAIL(ordinary)'
    }
    throw error
  }

  let policyMatches: boolean
  let noAuthRefused = true
  try {
    try {
      await keystore.debugSelfCheckGenerate(profile)
      throw new Error('Duplicate generation was accepted')
    } catch (error) {
      if (keystoreErrorCode(error) !== 'ERR_ALIAS_EXISTS') throw error
    }
    // A successful generation must report hardware backing itself, not just a consistent value.
    if (generated.securityLevel !== 'tee' && generated.securityLevel !== 'strongbox') {
      throw new Error('Generated key is not hardware-backed')
    }
    if (!generated.spki || !isP256Spki(generated.spki) || await keystore.publicKey(alias) !== generated.spki ||
        await keystore.securityLevel(alias) !== generated.securityLevel) {
      throw new Error('Keystore round trip mismatch')
    }
    policyMatches = hasExpectedPolicy(profile, await keystore.policy(alias))
    if (profile === 'approval') {
      // Non-interactive: the per-use key must refuse to sign without a BiometricPrompt authentication.
      noAuthRefused = await keystore.approvalRefusesWithoutAuth(alias).catch(() => false)
      console.log(`${tag} approval-no-auth: ${noAuthRefused ? 'PASS' : 'FAIL'}`)
    }
  } finally {
    await keystore.debugSelfCheckDelete(profile)
  }
  await checkAbsent()
  if (!policyMatches) return 'FAIL(policy)'
  if (!noAuthRefused) return 'FAIL(noauth)'
  if (!await checkOrdinaryLifecycle(profile)) return 'FAIL(ordinary)'
  return `PASS (${generated.securityLevel})`
}

export function runKeystoreSelfCheck(): Promise<string> {
  return inFlight ??= checkProfiles().finally(() => { inFlight = undefined })
}

async function checkConnectionPolicyProbe(): Promise<string> {
  try {
    const alias = 'gentle-policy-probe-connection'
    if (!await rejectsReserved(keystore.delete(alias))) return 'FAIL(reserved)'
    const policy = await keystore.debugPolicyProbe('connection')
    console.log(`${tag} connection-policy: readable=${policy.unlockedDeviceRequiredReadable} unlockedDeviceRequired=${policy.unlockedDeviceRequired} api=${Platform.Version}`)
    // The probe must leave nothing behind under its reserved alias (see the native module).
    if (hasExpectedPolicy('connection', policy) && await keystore.publicKey(alias) === null &&
        await keystore.securityLevel(alias) === null) return 'PASS(policy-probe)'
  } catch {
    // Keep probe failures separate from the normal software refusal.
  }
  return 'FAIL(policy-probe)'
}

async function checkConnectionProof(): Promise<string> {
  const alias = 'gentle-selfcheck-connection'
  if (!await rejectsReserved(keystore.generateConnection(alias, proofChallenge))) {
    throw new Error('Attested generation accepted a reserved alias')
  }
  const key = await keystore.debugSelfCheckGenerateConnection(proofChallenge)
  try {
    if (!key.attestationChain.length || !key.leafMatches) throw new Error('Attestation leaf mismatch')
    const spki = spkiHex(key.spki)
    const sig = await connectionProof(alias, proofTranscriptHash)
    if (!verifyConnectionProof(spki, proofTranscriptHash, sig)) throw new Error('Invalid connection proof')
    return `connection-proof: spki=${spki} transcript=${bytesToHex(proofTranscriptHash)} sig=${sig}`
  } finally {
    await keystore.debugSelfCheckDelete('connection')
    if (await keystore.publicKey(alias) !== null) throw new Error('Connection proof key remains')
  }
}

async function checkNonDebuggable(): Promise<string> {
  const outcomes = await Promise.allSettled([
    keystore.debugSelfCheckGenerate('connection'),
    keystore.debugSelfCheckDelete('connection'),
    keystore.debugPolicyProbe('connection'),
    keystore.debugSelfCheckGenerateConnection(proofChallenge),
    keystore.debugLockedSignProbe(proofChallenge, 90_000),
  ])
  const refused = outcomes.every(result =>
    result.status === 'rejected' && keystoreErrorCode(result.reason) === 'ERR_UNSUPPORTED')
  const line = refused ? 'non-debuggable: ERR_UNSUPPORTED x5' : 'non-debuggable: FAIL(non-debuggable)'
  console.log(`${tag} ${line}`)
  return line
}

async function checkProfiles(): Promise<string> {
  if (!keystore.isDebuggable()) return checkNonDebuggable()
  const recovered = await recoverPendingAlias(pendingAliasDeps)
  const results: string[] = []
  for (const profile of ['connection', 'approval'] as const) {
    let result: string
    try {
      result = recovered ? await checkProfile(profile) : 'FAIL(ordinary)'
    } catch (error) {
      result = `FAIL (${keystoreErrorCode(error)})`
    }
    let proofLine: string | undefined
    if (profile === 'connection' && result.startsWith('PASS (')) {
      try {
        proofLine = await checkConnectionProof()
      } catch {
        result = 'FAIL(proof)'
      }
    }
    const line = `${profile}: ${result}`
    console.log(`${tag} ${line}`)
    results.push(line)
    if (proofLine) console.log(`${tag} ${proofLine}`)
    if (__DEV__ && profile === 'connection' && result === 'ERR_SOFTWARE_ONLY') {
      const probeLine = `connection-policy: ${await checkConnectionPolicyProbe()}`
      console.log(`${tag} ${probeLine}`)
      results.push(probeLine)
    }
  }
  if (process.env.EXPO_PUBLIC_GENTLE_LOCKED_PROBE === '1') {
    const proof = await keystore.debugLockedSignProbe(proofChallenge, 90_000).catch(() => null)
    if (proof) {
      const { locked, spki, transcript } = proof
      const sig = normalizeLowS(proof.sig)
      const verified = verifyConnectionProof(spki, hexToBytes(transcript), sig)
      console.log(`${tag} locked-proof: locked=${locked} spki=${spki} transcript=${transcript} sig=${sig} verified=${verified}`)
    }
  }
  return results.join('\n')
}
