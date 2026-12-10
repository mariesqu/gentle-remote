package expo.modules.gentlekeystore

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.util.Log
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.NoSuchAlgorithmException
import java.security.NoSuchProviderException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

private const val STORE = "AndroidKeyStore"
private const val SELF_CHECK_ALIAS_PREFIX = "gentle-selfcheck-"
private const val PROBE_ALIAS_PREFIX = "gentle-policy-probe-"
private const val CONNECTION_CHECK_ALIAS = "${SELF_CHECK_ALIAS_PREFIX}connection"
private const val LOCKED_CHECK_ALIAS = "${SELF_CHECK_ALIAS_PREFIX}connection-locked"
private val hexPattern = Regex("[0-9a-fA-F]+")
private const val EC = KeyProperties.KEY_ALGORITHM_EC
// Guard the check-before-create and any rollback against other module calls.
private val aliasLock = Any()
// Serialize probe lifetimes so stale-key cleanup cannot delete an active probe's key.
private val lockedProbeLock = Any()

private enum class Failure {
  ERR_ALIAS_EXISTS, ERR_ALIAS_RESERVED, ERR_SOFTWARE_ONLY, ERR_NO_SECURE_LOCK, ERR_UNSUPPORTED,
  ERR_INVALID_ARGUMENT, ERR_WRONG_PROFILE, ERR_LOCK_TIMEOUT, ERR_FAILED
}

private class KeystoreFailure(val failure: Failure) :
  CodedException(failure.name, failure.name, null)

private fun fail(failure: Failure): Nothing = throw KeystoreFailure(failure)

private fun errorFor(error: Exception): Failure = when (error) {
  is KeystoreFailure -> error.failure
  is NoSuchAlgorithmException, is NoSuchProviderException, is UnsupportedOperationException ->
    Failure.ERR_UNSUPPORTED
  else -> Failure.ERR_FAILED
}

private enum class Profile(val requiresAuth: Boolean) {
  APPROVAL(true),
  CONNECTION(false)
}

private fun profileFor(name: String): Profile = when (name) {
  "approval" -> Profile.APPROVAL
  "connection" -> Profile.CONNECTION
  else -> fail(Failure.ERR_UNSUPPORTED)
}

private fun specBuilder(profile: Profile, alias: String, strongBox: Boolean): KeyGenParameterSpec.Builder {
  val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
    .setDigests(KeyProperties.DIGEST_SHA256)
    .setIsStrongBoxBacked(strongBox)
    .setUserAuthenticationRequired(profile.requiresAuth)
  if (profile.requiresAuth) {
    // With credential fallback the key is bound to the secure user ID, not just
    // a biometric enrollment. Enrollment changes alone need not replace it;
    // removing/resetting the secure credential still invalidates the key.
    builder.setUserAuthenticationParameters(
      0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
    ).setInvalidatedByBiometricEnrollment(false)
  } else {
    builder.setUnlockedDeviceRequired(false)
  }
  return builder
}

private fun generateKeyPair(spec: KeyGenParameterSpec): KeyPair =
  KeyPairGenerator.getInstance(EC, STORE).apply { initialize(spec) }.generateKeyPair()

private fun hardwareLevel(level: Int): String = when (level) {
  KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
  KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
  KeyProperties.SECURITY_LEVEL_SOFTWARE -> fail(Failure.ERR_SOFTWARE_ONLY)
  // UNKNOWN_SECURE doesn't identify TEE or StrongBox. Don't infer a backend.
  else -> fail(Failure.ERR_UNSUPPORTED)
}

private fun keyInfo(key: PrivateKey): KeyInfo =
  KeyFactory.getInstance(EC, STORE).getKeySpec(key, KeyInfo::class.java)

private fun KeyStore.keyInfoForAlias(alias: String): KeyInfo? =
  if (!containsAlias(alias)) null
  else keyInfo(getKey(alias, null) as? PrivateKey ?: fail(Failure.ERR_UNSUPPORTED))

private fun canReadUnlockRequirement(): Boolean = when {
  Build.VERSION.SDK_INT >= 37 -> true
  Build.VERSION.SDK_INT < 36 -> false
  else -> try {
    Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1
  } catch (_: NoSuchFieldError) {
    // Treat API 36 builds without the full-version field as 36.0.
    false
  }
}

private fun KeyInfo.policy(): Map<String, Any?> {
  val authType = userAuthenticationType
  val biometric = KeyProperties.AUTH_BIOMETRIC_STRONG
  val credential = KeyProperties.AUTH_DEVICE_CREDENTIAL
  val authenticators = buildList {
    if ((authType and biometric) != 0) add("biometric-strong")
    if ((authType and credential) != 0) add("device-credential")
    if ((authType and (biometric or credential).inv()) != 0) add("unknown")
  }
  val validity = userAuthenticationValidityDurationSeconds
  val unlockReadable = canReadUnlockRequirement()
  return mapOf(
    "userAuthenticationRequired" to isUserAuthenticationRequired,
    // KeyInfo can report -1 for the per-operation policy configured with 0.
    "userAuthenticationValidityDurationSeconds" to
      (if (isUserAuthenticationRequired && validity == -1) 0 else validity),
    "authenticators" to authenticators,
    "unlockedDeviceRequiredReadable" to unlockReadable,
    "unlockedDeviceRequired" to if (unlockReadable) isUnlockedDeviceRequired else null,
    "invalidatedByBiometricEnrollment" to isInvalidatedByBiometricEnrollment
  )
}

private fun derBase64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

private fun spki(key: PublicKey): String = derBase64(key.encoded ?: fail(Failure.ERR_FAILED))

private fun decodeHex(hex: String): ByteArray {
  if (hex.length % 2 != 0 || !hexPattern.matches(hex)) fail(Failure.ERR_INVALID_ARGUMENT)
  return ByteArray(hex.length / 2) { index -> hex.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
}

private fun decodeChallenge(hex: String): ByteArray {
  if (hex.length !in 32..256) fail(Failure.ERR_INVALID_ARGUMENT)
  return decodeHex(hex)
}

private fun attestationChain(store: KeyStore, alias: String, expectedSpki: String): List<String> {
  val chain = store.getCertificateChain(alias) ?: fail(Failure.ERR_FAILED)
  val leaf = chain.firstOrNull() as? X509Certificate ?: fail(Failure.ERR_FAILED)
  if (spki(leaf.publicKey) != expectedSpki) fail(Failure.ERR_FAILED)
  return chain.map { derBase64(it.encoded) }
}

private fun signConnectionKey(store: KeyStore, alias: String, transcriptHashHex: String): String {
  if (transcriptHashHex.length != 64) fail(Failure.ERR_INVALID_ARGUMENT)
  // Match deviceProofMessage in src/connection-proof.ts (ADR-0020 Amendment 1).
  val message = "gentle-remote/v1/device-proof-p256\u0000auth\u0000".toByteArray(Charsets.US_ASCII) +
    decodeHex(transcriptHashHex)
  val key = store.getKey(alias, null) as? PrivateKey ?: fail(Failure.ERR_FAILED)
  if (key.algorithm != EC) fail(Failure.ERR_WRONG_PROFILE)
  val info = keyInfo(key)
  if (info.isUserAuthenticationRequired ||
    (canReadUnlockRequirement() && info.isUnlockedDeviceRequired) ||
    info.keySize != 256 || info.purposes != KeyProperties.PURPOSE_SIGN ||
    KeyProperties.DIGEST_SHA256 !in info.digests) fail(Failure.ERR_WRONG_PROFILE)
  hardwareLevel(info.securityLevel)
  return Signature.getInstance("SHA256withECDSA").run {
    initSign(key)
    update(message)
    sign().joinToString("") { "%02x".format(it) }
  }
}

class GentleKeystoreModule : Module() {
  // Idempotent: points the service's ticks at this module instance's event emitter.
  private fun attachTicks() {
    ConnectionService.attach(this) { sendEvent("onConnectionTick", mapOf("at" to System.currentTimeMillis())) }
  }

  override fun definition() = ModuleDefinition {
    Name("GentleKeystore")

    // Sent about once a second by the running connection service (see ConnectionService), also with the screen
    // off, so JS can fire timers that React Native's frame-driven timers cannot.
    Events("onConnectionTick")

    // A module recreated by a JS reload while the service keeps running takes the tick sink over.
    OnCreate { if (ConnectionService.running) attachTicks() }

    OnDestroy { ConnectionService.detach(this@GentleKeystoreModule) }

    Function("isDebuggable") { isDebuggable() }

    // Keyguard state at this instant; null when the service is unavailable.
    Function("isDeviceLocked") {
      (appContext.reactContext?.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager)?.isDeviceLocked
    }

    // The title and text are shown as the permanent notification: short, fixed strings, never session content.
    Function("startConnectionService") { title: String, text: String ->
      if (title.isEmpty() || title.length > 64 || text.isEmpty() || text.length > 120) fail(Failure.ERR_INVALID_ARGUMENT)
      val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
      // Already running: only the text changes. A second startForegroundService is never sent.
      try {
        // Ticks are sent from the service's own thread to this module's event emitter.
        attachTicks()
        if (!ConnectionService.update(context, text)) ConnectionService.start(context, title, text)
      } catch (error: RuntimeException) { fail(Failure.ERR_FAILED) }
    }

    // True when the running service's notification was updated; false when no service runs.
    Function("updateConnectionService") { text: String ->
      if (text.isEmpty() || text.length > 120) fail(Failure.ERR_INVALID_ARGUMENT)
      val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
      try {
        // Also on a plain update: after a reload the service still runs and this is the first call JS makes.
        if (ConnectionService.running) attachTicks()
        ConnectionService.update(context, text)
      } catch (error: RuntimeException) { fail(Failure.ERR_FAILED) }
    }

    // JS asks this regularly (the tick watch), so a service that outlived its module gets its sink back.
    Function("isConnectionServiceRunning") { ConnectionService.running.also { if (it) attachTicks() } }

    Function("stopConnectionService") {
      val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
      try { ConnectionService.stop(context) } catch (error: RuntimeException) { fail(Failure.ERR_FAILED) }
    }

    AsyncFunction("generate") { profile: String, alias: String ->
      requireOrdinaryAlias(alias)
      withStore(alias) { store -> generate(store, profileFor(profile), alias) }
    }

    AsyncFunction("generateConnection") { alias: String, challengeHex: String ->
      requireOrdinaryAlias(alias)
      val challenge = decodeChallenge(challengeHex)
      withStore(alias) { store -> generate(store, Profile.CONNECTION, alias, challenge) }
    }

    AsyncFunction("generateApproval") { alias: String, challengeHex: String ->
      requireOrdinaryAlias(alias)
      val challenge = decodeChallenge(challengeHex)
      withStore(alias) { store -> generate(store, Profile.APPROVAL, alias, challenge) }
    }

    AsyncFunction("signConnection") { alias: String, transcriptHashHex: String ->
      if (alias == CONNECTION_CHECK_ALIAS) requireDebuggable() else requireOrdinaryAlias(alias)
      withStore(alias) { store -> signConnectionKey(store, alias, transcriptHashHex) }
    }

    AsyncFunction("publicKey") { alias: String ->
      withStore(alias) { store -> store.getCertificate(alias)?.publicKey?.let(::spki) }
    }

    AsyncFunction("delete") { alias: String ->
      requireOrdinaryAlias(alias)
      withStore(alias) { store -> store.deleteEntry(alias) }
    }

    AsyncFunction("securityLevel") { alias: String ->
      withStore(alias) { store -> store.keyInfoForAlias(alias)?.let { hardwareLevel(it.securityLevel) } }
    }

    AsyncFunction("policy") { alias: String ->
      withStore(alias) { store -> store.keyInfoForAlias(alias)?.policy() }
    }

    AsyncFunction("debugSelfCheckGenerate") { profile: String ->
      requireDebuggable()
      val keyProfile = profileFor(profile)
      val alias = "$SELF_CHECK_ALIAS_PREFIX$profile"
      withStore(alias) { store -> generate(store, keyProfile, alias) }
    }

    AsyncFunction("debugSelfCheckGenerateConnection") { challengeHex: String ->
      requireDebuggable()
      val challenge = decodeChallenge(challengeHex)
      withStore(CONNECTION_CHECK_ALIAS) { store ->
        generate(store, Profile.CONNECTION, CONNECTION_CHECK_ALIAS, challenge) + ("leafMatches" to true)
      }
    }

    AsyncFunction("debugSelfCheckDelete") { profile: String ->
      requireDebuggable()
      profileFor(profile)
      val alias = "$SELF_CHECK_ALIAS_PREFIX$profile"
      withStore(alias) { store -> store.deleteEntry(alias) }
    }

    AsyncFunction("debugLockedSignProbe") { challengeHex: String, waitMs: Int ->
      requireDebuggable()
      try {
        val fields = synchronized(lockedProbeLock) { lockedSignProbe(decodeChallenge(challengeHex), waitMs) }
        Log.i("GentleKeystoreLocked", "locked-sign: locked=${fields["locked"]} spki=${fields["spki"]} transcript=${fields["transcript"]} sig=${fields["sig"]}")
        fields
      } catch (error: Exception) {
        val failure = errorFor(error)
        Log.i("GentleKeystoreLocked", "locked-sign: ERROR ${failure.name}")
        fail(failure)
      }
    }

    AsyncFunction("debugPolicyProbe") { profile: String ->
      requireDebuggable()
      val keyProfile = profileFor(profile)
      val alias = "$PROBE_ALIAS_PREFIX$profile"
      withStore(alias) { store ->
        store.deleteEntry(alias) // Remove a stale probe key after a process interruption.
        try {
          // Only this probe accepts software backing. No key or signing operation crosses the bridge.
          val pair = generateKeyPair(specBuilder(keyProfile, alias, strongBox = false).build())
          keyInfo(pair.private).policy()
        } finally {
          store.deleteEntry(alias)
        }
      }
    }
  }

  private fun lockedSignProbe(challenge: ByteArray, waitMs: Int): Map<String, Any> {
    val service = appContext.reactContext?.getSystemService(Context.KEYGUARD_SERVICE)
    val keyguard = service as? KeyguardManager ?: fail(Failure.ERR_UNSUPPORTED)
    val alias = LOCKED_CHECK_ALIAS
    val key = withStore(alias) { store ->
      store.deleteEntry(alias) // Remove only this probe's stale key after a process interruption.
      generate(store, Profile.CONNECTION, alias, challenge)
    }
    try {
      val deadline = SystemClock.elapsedRealtime() + waitMs.coerceIn(5_000, 120_000)
      while (!keyguard.isDeviceLocked) {
        val remaining = deadline - SystemClock.elapsedRealtime()
        if (remaining <= 0) fail(Failure.ERR_LOCK_TIMEOUT)
        SystemClock.sleep(minOf(500L, remaining))
      }
      val transcript = "a5".repeat(32)
      val spkiHex = Base64.decode(key["spki"] as String, Base64.DEFAULT).joinToString("") { "%02x".format(it) }
      val sig = withStore(alias) { store ->
        if (SystemClock.elapsedRealtime() >= deadline) fail(Failure.ERR_LOCK_TIMEOUT)
        if (!keyguard.isDeviceLocked) fail(Failure.ERR_FAILED)
        signConnectionKey(store, alias, transcript)
      }
      if (!keyguard.isDeviceLocked) fail(Failure.ERR_FAILED)
      return mapOf("locked" to true, "spki" to spkiHex, "transcript" to transcript, "sig" to sig)
    } finally {
      withStore(alias) { store -> store.deleteEntry(alias) }
    }
  }

  private fun requireOrdinaryAlias(alias: String) {
    if (alias.startsWith(SELF_CHECK_ALIAS_PREFIX) || alias.startsWith(PROBE_ALIAS_PREFIX)) {
      fail(Failure.ERR_ALIAS_RESERVED)
    }
  }

  private fun isDebuggable(): Boolean {
    val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
    return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
  }

  private fun requireDebuggable() {
    if (!isDebuggable()) fail(Failure.ERR_UNSUPPORTED)
  }

  private fun <T> withStore(alias: String, block: (KeyStore) -> T): T = synchronized(aliasLock) {
    try {
      if (alias.isBlank()) fail(Failure.ERR_FAILED)
      block(KeyStore.getInstance(STORE).apply { load(null) })
    } catch (error: Exception) {
      // Strip provider messages and causes at the JS boundary.
      fail(errorFor(error))
    }
  }

  private fun generate(
    store: KeyStore, profile: Profile, alias: String, challenge: ByteArray? = null
  ): Map<String, Any> {
    if (store.containsAlias(alias)) fail(Failure.ERR_ALIAS_EXISTS)
    if (profile.requiresAuth) {
      val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
      val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        ?: fail(Failure.ERR_UNSUPPORTED)
      if (!keyguard.isDeviceSecure) fail(Failure.ERR_NO_SECURE_LOCK)
    }

    fun generateWithBackend(strongBox: Boolean): KeyPair {
      val builder = specBuilder(profile, alias, strongBox)
      if (challenge != null) builder.setAttestationChallenge(challenge)
      return generateKeyPair(builder.build())
    }

    var accepted = false
    try {
      var requestedStrongBox = true
      val pair = try {
        generateWithBackend(true)
      } catch (_: StrongBoxUnavailableException) {
        requestedStrongBox = false
        generateWithBackend(false)
      }
      val level = hardwareLevel(keyInfo(pair.private).securityLevel)
      if (requestedStrongBox && level != "strongbox") fail(Failure.ERR_UNSUPPORTED)
      val publicSpki = spki(pair.public)
      val result = mutableMapOf<String, Any>("securityLevel" to level, "spki" to publicSpki)
      if (challenge != null) result["attestationChain"] = attestationChain(store, alias, publicSpki)
      accepted = true
      return result
    } finally {
      // The alias was absent before generation. Roll back an unverified entry.
      if (!accepted) store.deleteEntry(alias)
    }
  }
}
