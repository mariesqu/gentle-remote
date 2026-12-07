package expo.modules.gentlekeystore

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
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
import java.security.spec.ECGenParameterSpec

private const val STORE = "AndroidKeyStore"
private const val EC = KeyProperties.KEY_ALGORITHM_EC
// Guard the check-before-create and any rollback against other module calls.
private val aliasLock = Any()

private enum class Failure {
  ERR_ALIAS_EXISTS, ERR_SOFTWARE_ONLY, ERR_NO_SECURE_LOCK, ERR_UNSUPPORTED, ERR_FAILED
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

private fun securityLevelOf(key: PrivateKey): String = hardwareLevel(
  KeyFactory.getInstance(EC, STORE).getKeySpec(key, KeyInfo::class.java).securityLevel
)

private fun spki(key: PublicKey): String = Base64.encodeToString(
  key.encoded ?: fail(Failure.ERR_FAILED), Base64.NO_WRAP
)

class GentleKeystoreModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("GentleKeystore")

    AsyncFunction("generate") { profile: String, alias: String ->
      withStore(alias) { store -> generate(store, profileFor(profile), alias) }
    }

    AsyncFunction("publicKey") { alias: String ->
      withStore(alias) { store -> store.getCertificate(alias)?.publicKey?.let(::spki) }
    }

    AsyncFunction("delete") { alias: String ->
      withStore(alias) { store -> store.deleteEntry(alias) }
    }

    AsyncFunction("securityLevel") { alias: String ->
      withStore(alias) { store ->
        if (!store.containsAlias(alias)) null
        else securityLevelOf(store.getKey(alias, null) as? PrivateKey ?: fail(Failure.ERR_UNSUPPORTED))
      }
    }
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

  private fun generate(store: KeyStore, profile: Profile, alias: String): Map<String, String> {
    if (store.containsAlias(alias)) fail(Failure.ERR_ALIAS_EXISTS)
    if (profile.requiresAuth) {
      val context = appContext.reactContext ?: fail(Failure.ERR_UNSUPPORTED)
      val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        ?: fail(Failure.ERR_UNSUPPORTED)
      if (!keyguard.isDeviceSecure) fail(Failure.ERR_NO_SECURE_LOCK)
    }

    var accepted = false
    try {
      var requestedStrongBox = true
      val pair = try {
        generateKeyPair(specBuilder(profile, alias, strongBox = true).build())
      } catch (_: StrongBoxUnavailableException) {
        requestedStrongBox = false
        generateKeyPair(specBuilder(profile, alias, strongBox = false).build())
      }
      val level = securityLevelOf(pair.private)
      if (requestedStrongBox && level != "strongbox") fail(Failure.ERR_UNSUPPORTED)
      val result = mapOf("securityLevel" to level, "spki" to spki(pair.public))
      accepted = true
      return result
    } finally {
      // The alias was absent before generation. Roll back an unverified entry.
      if (!accepted) store.deleteEntry(alias)
    }
  }
}
