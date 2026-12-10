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
  /** Shows a BiometricPrompt (fingerprint, or the device PIN as fallback) for this one signature and resolves with
   * the DER signature hex. Rejects ERR_CANCELLED, ERR_AUTH_FAILED, ERR_KEY_INVALIDATED, ERR_NO_SECURE_LOCK,
   * ERR_UNAVAILABLE. */
  signApproval(alias: string, messageHex: string, title: string, subtitle: string): Promise<string>
  /** Non-interactive: true when the approval key refuses to sign without authentication. */
  approvalRefusesWithoutAuth(alias: string): Promise<boolean>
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

export type ApprovalSignError =
  'cancelled' | 'auth_failed' | 'key_invalidated' | 'no_secure_lock' | 'unavailable'

const approvalErrors: Record<string, ApprovalSignError> = {
  ERR_CANCELLED: 'cancelled',
  ERR_AUTH_FAILED: 'auth_failed',
  ERR_KEY_INVALIDATED: 'key_invalidated',
  ERR_NO_SECURE_LOCK: 'no_secure_lock',
}

/** The typed refusal of `signApproval`; anything else (bad alias or key, no activity) is `unavailable`. */
export class ApprovalSignFailure extends Error {
  constructor(readonly reason: ApprovalSignError) {
    super(reason)
    this.name = 'ApprovalSignFailure'
  }
}

/**
 * Signs `message` (built by phone-request.ts) with the approval key behind a per-use biometric/device-credential
 * prompt, returning the low-S DER signature hex. `title` and `subtitle` are a short fixed summary of what is being
 * approved: they are shown on the prompt, so they never carry secrets. Throws `ApprovalSignFailure`.
 */
export async function signApproval(
  alias: string, message: Uint8Array, prompt: { title: string; subtitle: string },
): Promise<string> {
  let der: string
  try {
    der = await keystore.signApproval(alias, bytesToHex(message), prompt.title, prompt.subtitle)
  } catch (error) {
    const code = typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : ''
    throw new ApprovalSignFailure(approvalErrors[code] ?? 'unavailable')
  }
  return normalizeLowS(der)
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
    case 'ERR_CANCELLED':
    case 'ERR_AUTH_FAILED':
    case 'ERR_KEY_INVALIDATED':
    case 'ERR_UNAVAILABLE':
      return code
    default:
      return 'ERR_FAILED'
  }
}
