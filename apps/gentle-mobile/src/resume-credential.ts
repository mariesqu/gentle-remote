import * as SecureStore from 'expo-secure-store'
import { z } from 'zod'

/** 32 random bytes as unpadded base64url: the relay's connect credential for a paired phone. */
export const resumeTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/)

// expo-secure-store on Android keeps values AES-GCM encrypted under an Android Keystore key, and
// without `requireAuthentication` they stay readable while the phone is locked (needed to reconnect
// in the background). The paired-record marker in AsyncStorage holds aliases only, never this token.
// SecureStore keys allow letters, digits, `.`, `-` and `_`; the connection alias fits.
const keyFor = (connectionAlias: string) => `gentle-resume-${connectionAlias}`

export async function storeResumeToken(connectionAlias: string, token: string): Promise<void> {
  await SecureStore.setItemAsync(keyFor(connectionAlias), resumeTokenSchema.parse(token))
}

/** Forget the token stored for a connection alias; a missing token is not an error. */
export async function removeResumeToken(connectionAlias: string): Promise<void> {
  await SecureStore.deleteItemAsync(keyFor(connectionAlias))
}

/** The relay resume token stored for a paired record's connection alias, or null when there is none. */
export async function resumeTokenFor(connectionAlias: string): Promise<string | null> {
  const stored = await SecureStore.getItemAsync(keyFor(connectionAlias))
  const parsed = resumeTokenSchema.safeParse(stored)
  return parsed.success ? parsed.data : null
}
