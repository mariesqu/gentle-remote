package dev.gentleremote.keyprobe;

import android.app.Activity;
import android.content.pm.FeatureInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Log;
import android.widget.TextView;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import org.json.JSONObject;

public final class ProbeActivity extends Activity {
    private static final String STORE = "AndroidKeyStore";
    private static final String TAG = "GentleKeyProbe";
    private static final String ECDSA = "SHA256withECDSA";
    private static FutureTask<String> result;

    private static synchronized FutureTask<String> resultFor(PackageManager packages) {
        // A display/configuration change can recreate the Activity mid-run.
        if (result == null) result = new FutureTask<>(() -> {
            String json = new Measurement().measure(packages).toString();
            Log.i(TAG, json);
            return json;
        });
        return result;
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView screen = new TextView(this);
        screen.setText("Measuring Android Keystore capabilities…");
        setContentView(screen);
        FutureTask<String> task = resultFor(getPackageManager());
        new Thread(() -> {
            try {
                task.run();
                String json = task.get();
                runOnUiThread(() -> screen.setText(json));
            } catch (Exception failure) {
                // Never render exception details or data from a provider.
                runOnUiThread(() -> screen.setText("Probe failed before producing a result."));
            }
        }).start();
    }

    private static final class Measurement {
        private KeyStore store;

        private JSONObject measure(PackageManager packages) throws Exception {
            store = KeyStore.getInstance(STORE);
            store.load(null);
            int hardwareVersion = 0;
            for (FeatureInfo feature : packages.getSystemAvailableFeatures()) {
                if (PackageManager.FEATURE_HARDWARE_KEYSTORE.equals(feature.name)) hardwareVersion = feature.version;
            }
            boolean strongBox = packages.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
            JSONObject ed = signing("ed25519", false);
            JSONObject aes = wrap(strongBox);
            if (strongBox && !aes.getString("status").equals("supported")) aes = fallback(aes, wrap(false));
            JSONObject p = signing("secp256r1", strongBox);
            if (strongBox && !p.getString("status").equals("supported")) p = fallback(p, signing("secp256r1", false));
            boolean pStrongBox = "strongbox".equals(p.getString("level"));
            p.put("perUseAuth", p.getBoolean("generated") && authPolicy(pStrongBox, p.getString("level")));
            p.put("attestation", p.getBoolean("generated") ? attest(pStrongBox) : emptyChain());
            return new JSONObject().put("model", Build.MODEL).put("android", Build.VERSION.RELEASE)
                .put("securityPatch", Build.VERSION.SECURITY_PATCH).put("strongBoxFeature", strongBox)
                .put("hardwareKeystoreVersion", hardwareVersion).put("ed25519", ed)
                .put("aes256Gcm", aes).put("p256", p);
        }

        private static String level(KeyInfo info) {
            switch (info.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "strongbox";
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "tee";
                case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "software";
                default: return "unknown";
            }
        }

        private static KeyInfo info(KeyPair pair) throws Exception {
            return KeyFactory.getInstance("EC", STORE)
                .getKeySpec(pair.getPrivate(), KeyInfo.class);
        }

        private static KeyGenParameterSpec.Builder ec(String alias, String curve, boolean strongBox) {
            return new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec(curve)).setIsStrongBoxBacked(strongBox)
                .setDigests(curve.equals("ed25519") ? KeyProperties.DIGEST_NONE : KeyProperties.DIGEST_SHA256);
        }

        private static KeyPair generate(KeyGenParameterSpec.Builder spec) throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", STORE);
            generator.initialize(spec.build());
            return generator.generateKeyPair();
        }

        private static String failureStatus(Throwable error, boolean strongBox) {
            for (int depth = 0; error != null && depth < 8; depth++, error = error.getCause()) {
                if (error instanceof StrongBoxUnavailableException) return strongBox ? "unsupported" : "failed";
                if (error instanceof NoSuchAlgorithmException || error instanceof InvalidAlgorithmParameterException
                    || error instanceof UnsupportedOperationException) return "unsupported";
                if (!(error instanceof ProviderException)) break;
            }
            return "failed";
        }

        private static JSONObject fallback(JSONObject first, JSONObject second) throws Exception {
            // A failed StrongBox test plus an unsupported fallback is still indeterminate.
            if (first.getString("status").equals("failed") && second.getString("status").equals("unsupported")) return first;
            return second;
        }

        private JSONObject signing(String curve, boolean strongBox) throws Exception {
            String alias = UUID.randomUUID().toString();
            boolean ed = curve.equals("ed25519");
            KeyPair pair = null;
            String backing = "unknown";
            boolean signed = false;
            String status = "failed";
            try {
                pair = generate(ec(alias, curve, strongBox));
                try { backing = level(info(pair)); }
                catch (Exception unavailable) { /* Metadata failure does not prevent signing. */ }
                Signature signature = Signature.getInstance(ed ? "Ed25519" : ECDSA);
                signature.initSign(pair.getPrivate());
                signature.update((byte) 42);
                signed = signature.sign().length > 0;
                if (signed) status = "supported";
            } catch (Exception unavailable) {
                status = failureStatus(unavailable, strongBox);
            } finally {
                store.deleteEntry(alias);
            }
            return new JSONObject().put("status", status).put("generated", pair != null).put("level", backing)
                .put("nonExportable", pair != null && pair.getPrivate().getEncoded() == null)
                .put("signs", signed);
        }

        private JSONObject wrap(boolean strongBox) throws Exception {
            String alias = UUID.randomUUID().toString();
            String backing = "unknown";
            boolean roundTrip = false;
            String status = "failed";
            byte[] fixture = new byte[32];
            new SecureRandom().nextBytes(fixture);
            try {
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
                generator.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setIsStrongBoxBacked(strongBox).build());
                SecretKey key = generator.generateKey();
                try {
                    backing = level((KeyInfo) SecretKeyFactory.getInstance("AES", STORE).getKeySpec(key, KeyInfo.class));
                } catch (Exception unavailable) {
                    // Metadata failure does not prevent testing encryption and decryption.
                }
                Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding");
                encrypt.init(Cipher.ENCRYPT_MODE, key);
                byte[] wrapped = encrypt.doFinal(fixture);
                Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding");
                decrypt.init(Cipher.DECRYPT_MODE, key, encrypt.getParameters());
                byte[] unwrapped = decrypt.doFinal(wrapped);
                roundTrip = Arrays.equals(fixture, unwrapped);
                if (roundTrip) status = "supported";
                Arrays.fill(unwrapped, (byte) 0);
            } catch (Exception unavailable) {
                status = failureStatus(unavailable, strongBox);
            } finally {
                Arrays.fill(fixture, (byte) 0);
                store.deleteEntry(alias);
            }
            return new JSONObject().put("status", status).put("level", backing).put("roundTrip", roundTrip);
        }

        private boolean authPolicy(boolean strongBox, String expectedLevel) throws Exception {
            String alias = UUID.randomUUID().toString();
            try {
                KeyPair pair = generate(ec(alias, "secp256r1", strongBox).setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL));
                KeyInfo auth = info(pair);
                if ("unknown".equals(expectedLevel) || !expectedLevel.equals(level(auth))
                    || !auth.isUserAuthenticationRequired() || auth.getUserAuthenticationValidityDurationSeconds() > 0) return false;
                Signature signer = Signature.getInstance(ECDSA);
                try {
                    signer.initSign(pair.getPrivate());
                    signer.update((byte) 42);
                    signer.sign();
                    return false;
                } catch (UserNotAuthenticatedException denied) {
                    return true;
                } catch (SignatureException denied) {
                    for (Throwable cause = denied.getCause(); cause != null; cause = cause.getCause()) {
                        if (cause instanceof UserNotAuthenticatedException) return true;
                        if (cause instanceof android.security.KeyStoreException &&
                            ((android.security.KeyStoreException) cause).requiresUserAuthentication()) return true;
                    }
                    return false;
                }
            } catch (Exception unavailable) {
                return false;
            } finally {
                store.deleteEntry(alias);
            }
        }

        private static JSONObject emptyChain() throws Exception {
            return new JSONObject().put("chainLength", 0).put("rootSubject", "");
        }

        private JSONObject attest(boolean strongBox) throws Exception {
            String alias = UUID.randomUUID().toString();
            byte[] challenge = new byte[32];
            new SecureRandom().nextBytes(challenge);
            Certificate[] chain;
            try {
                generate(ec(alias, "secp256r1", strongBox).setAttestationChallenge(challenge));
                chain = store.getCertificateChain(alias);
            } catch (Exception unavailable) {
                return emptyChain();
            } finally {
                store.deleteEntry(alias);
            }
            if (chain == null || chain.length == 0) return emptyChain();
            X509Certificate last = (X509Certificate) chain[chain.length - 1];
            String root = chain.length > 1 && last.getSubjectX500Principal().equals(last.getIssuerX500Principal())
                ? last.getSubjectX500Principal().getName() : "";
            return new JSONObject().put("chainLength", chain.length).put("rootSubject", root);
        }
    }
}
