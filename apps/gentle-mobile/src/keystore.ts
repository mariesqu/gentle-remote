import { requireNativeModule } from 'expo-modules-core'

export type KeyProfile = 'approval' | 'connection'
export type KeySecurityLevel = 'strongbox' | 'tee'

export interface GeneratedKey {
  securityLevel: KeySecurityLevel
  /** Base64 of the DER SubjectPublicKeyInfo. */
  spki: string
}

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
  generate(profile: KeyProfile, alias: string): Promise<GeneratedKey>
  publicKey(alias: string): Promise<string | null>
  delete(alias: string): Promise<void>
  securityLevel(alias: string): Promise<KeySecurityLevel | null>
  policy(alias: string): Promise<KeyPolicy | null>
  debugSelfCheckGenerate(profile: KeyProfile): Promise<GeneratedKey>
  debugSelfCheckDelete(profile: KeyProfile): Promise<void>
  debugPolicyProbe(profile: KeyProfile): Promise<KeyPolicy>
}

export const keystore = requireNativeModule<KeystoreModule>('GentleKeystore')

export function keystoreErrorCode(error: unknown) {
  const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : null
  switch (code) {
    case 'ERR_ALIAS_EXISTS':
    case 'ERR_ALIAS_RESERVED':
    case 'ERR_SOFTWARE_ONLY':
    case 'ERR_NO_SECURE_LOCK':
    case 'ERR_UNSUPPORTED':
      return code
    default:
      return 'ERR_FAILED'
  }
}
