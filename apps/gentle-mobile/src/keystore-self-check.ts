import { randomUUID } from 'expo-crypto'
import { keystore, keystoreErrorCode, type KeyProfile } from './keystore'

const tag = 'GentleKeystore self-check'

async function checkProfile(profile: KeyProfile): Promise<string> {
  const alias = `gentle.debug.${profile}.${randomUUID()}`
  const checkAbsent = async () => {
    if (await keystore.publicKey(alias) !== null || await keystore.securityLevel(alias) !== null) {
      throw new Error('Key remains after deletion or refusal')
    }
  }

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
  } finally {
    await keystore.delete(alias)
  }
  await checkAbsent()
  return `PASS (${generated.securityLevel})`
}

export async function runKeystoreSelfCheck(): Promise<string> {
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
