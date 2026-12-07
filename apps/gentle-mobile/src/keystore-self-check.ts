import { keystore, keystoreErrorCode, type KeyPolicy, type KeyProfile } from './keystore'

const tag = 'GentleKeystore self-check'
let inFlight: Promise<string> | undefined

function hasExpectedPolicy(profile: KeyProfile, policy: KeyPolicy | null): boolean {
  if (!policy) return false
  if (profile === 'connection') {
    // Android < 36.1 cannot read the unlock requirement from KeyInfo.
    return policy.userAuthenticationRequired === false &&
      (policy.unlockedDeviceRequired === false || policy.unlockedDeviceRequired === null)
  }
  return policy.userAuthenticationRequired === true &&
    policy.userAuthenticationValidityDurationSeconds === 0 &&
    policy.authenticators.includes('biometric-strong') &&
    policy.authenticators.includes('device-credential') &&
    !policy.authenticators.includes('unknown')
}

async function checkProfile(profile: KeyProfile): Promise<string> {
  // Reserved for this debug-only check. Never use these aliases for production keys.
  const alias = `gentle-selfcheck-${profile}`
  const checkAbsent = async () => {
    if (await keystore.publicKey(alias) !== null || await keystore.securityLevel(alias) !== null) {
      throw new Error('Key remains after deletion or refusal')
    }
  }

  await keystore.delete(alias)
  let generated
  try {
    generated = await keystore.generate(profile, alias)
  } catch (error) {
    const code = keystoreErrorCode(error)
    if (code === 'ERR_SOFTWARE_ONLY' || (profile === 'approval' && code === 'ERR_NO_SECURE_LOCK')) {
      await checkAbsent()
      return code
    }
    throw error
  }

  let policyMatches: boolean
  try {
    try {
      await keystore.generate(profile, alias)
      throw new Error('Duplicate generation was accepted')
    } catch (error) {
      if (keystoreErrorCode(error) !== 'ERR_ALIAS_EXISTS') throw error
    }
    if (!generated.spki || await keystore.publicKey(alias) !== generated.spki ||
        await keystore.securityLevel(alias) !== generated.securityLevel) {
      throw new Error('Keystore round trip mismatch')
    }
    policyMatches = hasExpectedPolicy(profile, await keystore.policy(alias))
  } finally {
    await keystore.delete(alias)
  }
  await checkAbsent()
  return policyMatches ? `PASS (${generated.securityLevel})` : 'FAIL(policy)'
}

export function runKeystoreSelfCheck(): Promise<string> {
  return inFlight ??= checkProfiles().finally(() => { inFlight = undefined })
}

async function checkProfiles(): Promise<string> {
  const results: string[] = []
  for (const profile of ['connection', 'approval'] as const) {
    let result: string
    try {
      result = await checkProfile(profile)
    } catch (error) {
      result = `FAIL (${keystoreErrorCode(error)})`
    }
    const line = `${profile}: ${result}`
    console.log(`${tag} ${line}`)
    results.push(line)
  }
  return results.join('\n')
}
