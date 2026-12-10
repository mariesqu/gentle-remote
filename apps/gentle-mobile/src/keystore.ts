import { bytesToHex } from '@noble/hashes/utils'
import { requireNativeModule } from 'expo-modules-core'
import { normalizeLowS } from './connection-proof'

export type KeyProfile = 'approval' | 'connection'
export type KeySecurityLevel = 'strongbox' | 'tee'

export interface GeneratedKey {
  securityLevel: KeySecurityLevel
  /** Base64 of the DER SubjectPublicKeyInfo. */
  spki: string
}

export interface AttestedKey extends GeneratedKey {
  /** Base64 DER certificates, leaf first. */
  attestationChain: string[]
}

export type AttestedConnectionKey = AttestedKey

export interface KeyPolicy {
  userAuthenticationRequired: boolean
  /** Per-use authentication is reported as 0. */
  userAuthenticationValidityDurationSeconds: number
  authenticators: ('biometric-strong' | 'device-credential' | 'unknown')[]
  /** Whether this OS can read the unlock requirement back (Android API 36.1 and later). */
  unlockedDeviceRequiredReadable: boolean
  /** Null when the flag is not readable on this OS. */
  unlockedDeviceRequired: boolean | null
  invalidatedByBiometricEnrollment: boolean
}

interface KeystoreModule {
  isDebuggable(): boolean
  /** `KeyguardManager.isDeviceLocked` now; null when unavailable. */
  isDeviceLocked(): boolean | null
  /** Start the foreground service that holds the relay connection, or update its notification text.
   * Call while the app is visible (Android refuses a background start). Fixed text, never session content. */
  startConnectionService(title: string, text: string): void
  /** Change the running notification's text on the same id; false when the service is not running. */
  updateConnectionService(text: string): boolean
  isConnectionServiceRunning(): boolean
  stopConnectionService(): void
  /** `onConnectionTick`: sent about once a second by the running connection service's native thread, also
   * with the screen off (native-timers.ts uses it to fire due timers). */
  addListener(event: 'onConnectionTick', listener: () => void): { remove(): void }
  generate(profile: KeyProfile, alias: string): Promise<GeneratedKey>
  generateConnection(alias: string, challengeHex: string): Promise<AttestedKey>
  generateApproval(alias: string, challengeHex: string): Promise<AttestedKey>
  signConnection(alias: string, transcriptHashHex: string): Promise<string>
  publicKey(alias: string): Promise<string | null>
  delete(alias: string): Promise<void>
  securityLevel(alias: string): Promise<KeySecurityLevel | null>
  policy(alias: string): Promise<KeyPolicy | null>
  debugSelfCheckGenerate(profile: KeyProfile): Promise<GeneratedKey>
  debugSelfCheckGenerateConnection(challengeHex: string): Promise<AttestedKey & { leafMatches: boolean }>
  debugLockedSignProbe(challengeHex: string, waitMs: number): Promise<{
    locked: boolean; spki: string; transcript: string; sig: string
  }>
  debugSelfCheckDelete(profile: KeyProfile): Promise<void>
  debugPolicyProbe(profile: KeyProfile): Promise<KeyPolicy>
}

export const keystore = requireNativeModule<KeystoreModule>('GentleKeystore')

export async function connectionProof(alias: string, transcriptHash: Uint8Array): Promise<string> {
  return normalizeLowS(await keystore.signConnection(alias, bytesToHex(transcriptHash)))
}

export function keystoreErrorCode(error: unknown) {
  const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : null
  switch (code) {
    case 'ERR_ALIAS_EXISTS':
    case 'ERR_ALIAS_RESERVED':
    case 'ERR_SOFTWARE_ONLY':
    case 'ERR_NO_SECURE_LOCK':
    case 'ERR_UNSUPPORTED':
    case 'ERR_INVALID_ARGUMENT':
    case 'ERR_WRONG_PROFILE':
      return code
    default:
      return 'ERR_FAILED'
  }
}
