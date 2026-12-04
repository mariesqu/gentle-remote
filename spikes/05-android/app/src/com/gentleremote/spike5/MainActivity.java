package com.gentleremote.spike5;

import android.app.Activity;
import android.content.Intent;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Throwaway spike-5 harness. Driven by `am start --es cmd <name>`; evidence in files/evidence.log + logcat tag SPIKE5. */
public class MainActivity extends Activity {
    static final String TAG = "SPIKE5";
    String ALIAS = "approval_p256";
    boolean ed = false; // key=ed25519 selects the Ed25519 variant

    /** Signature algorithm names tried for the selected key type. */
    Signature newSig() throws Exception {
        if (!ed) return Signature.getInstance("SHA256withECDSA");
        String[] names = {"Ed25519", "NONEwithEdDSA", "EdDSA", "NONEwithEd25519"};
        Throwable last = null;
        for (String n : names) {
            try {
                Signature s = Signature.getInstance(n);
                log("SIGALG using " + n + " provider=" + s.getProvider().getName());
                return s;
            } catch (Throwable t) {
                log("SIGALG " + n + " -> " + err(t));
                last = t;
            }
        }
        throw new Exception("no Ed25519 Signature algorithm", last);
    }
    static final String DEFAULT_MSG =
        "gentle-remote/v1/permission.respond|session=S1|epoch=1|device=D1|req=R1|decision=allow-once";

    TextView tv;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        tv = new TextView(this);
        tv.setTextSize(12);
        setContentView(tv);
        handle(getIntent());
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        handle(i);
    }

    void log(String s) {
        Log.i(TAG, s);
        try (FileOutputStream f = new FileOutputStream(new File(getFilesDir(), "evidence.log"), true)) {
            f.write((s + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            Log.e(TAG, "log write failed", t);
        }
        runOnUiThread(() -> tv.append(s + "\n"));
    }

    static String err(Throwable t) {
        StringBuilder sb = new StringBuilder();
        Throwable c = t;
        int d = 0;
        while (c != null && d++ < 5) {
            if (sb.length() > 0) sb.append(" <- cause: ");
            sb.append(c.getClass().getName()).append(": ").append(c.getMessage());
            c = c.getCause();
        }
        return sb.toString();
    }

    void handle(Intent i) {
        String cmd = i.getStringExtra("cmd");
        if ("clear".equals(cmd)) {
            new File(getFilesDir(), "evidence.log").delete();
            return;
        }
        String msg = i.getStringExtra("msg");
        if (msg == null) msg = DEFAULT_MSG;
        ed = "ed25519".equals(i.getStringExtra("key"));
        ALIAS = ed ? "approval_ed25519" : "approval_p256";
        log("=== cmd=" + cmd + " device=" + android.os.Build.MODEL + " sdk=" + android.os.Build.VERSION.SDK_INT + " ===");
        try {
            if ("algos".equals(cmd)) algos();
            else if ("gen".equals(cmd)) gen();
            else if ("info".equals(cmd)) info();
            else if ("signnoauth".equals(cmd)) signNoAuth(msg);
            else if ("signbio".equals(cmd)) signBio(msg);
            else if ("delete".equals(cmd)) delete();
            else if ("signctl".equals(cmd)) signCtl(msg);
            else log("unknown cmd");
        } catch (Throwable t) {
            log("CMD_FAILED " + err(t));
        }
        if (!"signbio".equals(cmd)) log("CMD_DONE " + cmd);
    }

    // ---- algorithm support -------------------------------------------------------------------

    void tryGen(String label, String kpgAlg, String curve, int purposes, String[] digests) {
        String alias = "probe_" + label;
        try {
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias, purposes);
            if (curve != null) b.setAlgorithmParameterSpec(new ECGenParameterSpec(curve));
            if (digests != null) b.setDigests(digests);
            KeyPairGenerator g = KeyPairGenerator.getInstance(kpgAlg, "AndroidKeyStore");
            g.initialize(b.build());
            java.security.KeyPair kp = g.generateKeyPair();
            log("ALGO " + label + " kpg=" + kpgAlg + " curve=" + curve + " -> OK pubAlg=" + kp.getPublic().getAlgorithm()
                + " fmt=" + kp.getPublic().getFormat() + " encLen=" + kp.getPublic().getEncoded().length);
        } catch (Throwable t) {
            log("ALGO " + label + " kpg=" + kpgAlg + " curve=" + curve + " -> FAIL " + err(t));
        } finally {
            try {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                ks.deleteEntry(alias);
            } catch (Throwable ignore) { }
        }
    }

    void algos() throws Exception {
        int S = KeyProperties.PURPOSE_SIGN;
        tryGen("ec_secp256r1", "EC", "secp256r1", S, new String[] {KeyProperties.DIGEST_SHA256});
        tryGen("ec_secp384r1", "EC", "secp384r1", S, new String[] {KeyProperties.DIGEST_SHA256});
        tryGen("ec_ed25519_curve_lower", "EC", "ed25519", S, new String[] {KeyProperties.DIGEST_NONE});
        tryGen("ec_Ed25519_curve", "EC", "Ed25519", S, new String[] {KeyProperties.DIGEST_NONE});
        tryGen("ec_curve25519_sign", "EC", "curve25519", S, new String[] {KeyProperties.DIGEST_NONE});
        tryGen("ec_curve25519_nodigest", "EC", "curve25519", S, null);
        tryGen("ec_x25519_agree", "EC", "x25519", KeyProperties.PURPOSE_AGREE_KEY, null);
        tryGen("ec_curve25519_agree", "EC", "curve25519", KeyProperties.PURPOSE_AGREE_KEY, null);
        tryGen("kpg_Ed25519", "Ed25519", null, S, new String[] {KeyProperties.DIGEST_NONE});
        tryGen("kpg_EdDSA", "EdDSA", null, S, new String[] {KeyProperties.DIGEST_NONE});
        tryGen("kpg_XDH", "XDH", null, KeyProperties.PURPOSE_AGREE_KEY, null);
        tryGen("kpg_X25519", "X25519", null, KeyProperties.PURPOSE_AGREE_KEY, null);

        // StrongBox request
        try {
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("probe_strongbox", S)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(true).build();
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            g.initialize(spec);
            g.generateKeyPair();
            log("STRONGBOX request -> OK (unexpected)");
        } catch (Throwable t) {
            log("STRONGBOX request -> FAIL " + err(t));
        } finally {
            try { KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null); ks.deleteEntry("probe_strongbox"); } catch (Throwable ignore) { }
        }
        log("HAS_FEATURE strongbox=" + getPackageManager().hasSystemFeature("android.hardware.strongbox_keystore")
            + " hwkeystore=" + getPackageManager().getSystemAvailableFeatures().length);

        // Software providers (not usable for hardware-bound keys, informational)
        for (String alg : new String[] {"Ed25519", "EdDSA", "X25519", "XDH"}) {
            try {
                Signature s = alg.startsWith("Ed") ? Signature.getInstance(alg) : null;
                KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
                log("SOFTWARE_PROVIDER " + alg + " kpg provider=" + g.getProvider().getName() + (s != null ? " sig provider=" + s.getProvider().getName() : ""));
            } catch (Throwable t) {
                log("SOFTWARE_PROVIDER " + alg + " -> " + err(t));
            }
        }
        Provider p = Security.getProvider("AndroidKeyStore");
        List<String> svc = new ArrayList<>();
        for (Provider.Service s : p.getServices()) svc.add(s.getType() + "." + s.getAlgorithm());
        Collections.sort(svc);
        log("ANDROIDKEYSTORE_SERVICES " + svc);
    }

    // ---- key generation ----------------------------------------------------------------------

    KeyGenParameterSpec.Builder approvalSpec(boolean attest) {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec(ed ? "ed25519" : "secp256r1"))
            .setDigests(ed ? KeyProperties.DIGEST_NONE : KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0,
                KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
        if (attest) b.setAttestationChallenge("gentle-remote-spike5".getBytes(StandardCharsets.UTF_8));
        return b;
    }

    void gen() throws Exception {
        delete();
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        try {
            g.initialize(approvalSpec(true).build());
            g.generateKeyPair();
            log("GEN ok with attestation challenge");
        } catch (Throwable t) {
            log("GEN with attestation FAILED " + err(t) + "; retrying without");
            delete();
            g.initialize(approvalSpec(false).build());
            g.generateKeyPair();
            log("GEN ok without attestation");
        }
        info();
    }

    void delete() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) {
            ks.deleteEntry(ALIAS);
            log("DELETED alias " + ALIAS);
        }
    }

    void info() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        PrivateKey priv = (PrivateKey) ks.getKey(ALIAS, null);
        if (priv == null) { log("INFO no key"); return; }
        KeyInfo ki = null;
        for (String a : new String[] {priv.getAlgorithm(), "EC", "XDH"}) {
            try {
                ki = KeyFactory.getInstance(a, "AndroidKeyStore").getKeySpec(priv, KeyInfo.class);
                break;
            } catch (Throwable t) {
                log("KEYFACTORY " + a + " -> " + err(t));
            }
        }
        if (ki == null) { log("KEYINFO unavailable"); return; }
        log("KEYINFO alias=" + ki.getKeystoreAlias() + " alg=" + priv.getAlgorithm() + " size=" + ki.getKeySize()
            + " insideSecureHardware=" + ki.isInsideSecureHardware()
            + " securityLevel=" + secLevel(ki.getSecurityLevel())
            + " userAuthRequired=" + ki.isUserAuthenticationRequired()
            + " userAuthEnforcedBySecureHardware=" + ki.isUserAuthenticationRequirementEnforcedBySecureHardware()
            + " authValiditySeconds=" + ki.getUserAuthenticationValidityDurationSeconds()
            + " authTypes=" + ki.getUserAuthenticationType() + " (1=DEVICE_CREDENTIAL,2=BIOMETRIC)"
            + " invalidatedByBiometricEnrollment=" + ki.isInvalidatedByBiometricEnrollment()
            + " trustedUserPresenceRequired=" + ki.isTrustedUserPresenceRequired()
            + " digests=" + java.util.Arrays.toString(ki.getDigests())
            + " purposes=" + ki.getPurposes());
        PublicKey pub = ks.getCertificate(ALIAS).getPublicKey();
        log("PUBKEY_SPKI_B64=" + Base64.encodeToString(pub.getEncoded(), Base64.NO_WRAP));
        Certificate[] chain = ks.getCertificateChain(ALIAS);
        log("CERT_CHAIN_LEN=" + (chain == null ? 0 : chain.length));
        if (chain != null) {
            for (int i = 0; i < chain.length; i++) {
                log("CERT_" + i + "_DER_B64=" + Base64.encodeToString(chain[i].getEncoded(), Base64.NO_WRAP));
            }
        }
    }

    static String secLevel(int l) {
        switch (l) {
            case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "SOFTWARE";
            case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TRUSTED_ENVIRONMENT";
            case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "STRONGBOX";
            default: return "UNKNOWN(" + l + ")";
        }
    }

    // ---- signing -----------------------------------------------------------------------------

    PrivateKey priv() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return (PrivateKey) ks.getKey(ALIAS, null);
    }

    /** Attempts to sign with NO BiometricPrompt: must fail. Records where it fails. */
    void signNoAuth(String msg) throws Exception {
        PrivateKey k = priv();
        Signature s = newSig();
        try {
            s.initSign(k);
            log("NOAUTH initSign -> OK (operation begun; auth is checked later)");
        } catch (Throwable t) {
            log("NOAUTH initSign -> FAIL " + err(t));
            return;
        }
        try {
            s.update(msg.getBytes(StandardCharsets.UTF_8));
            byte[] sig = s.sign();
            log("NOAUTH sign -> UNEXPECTED SUCCESS len=" + sig.length);
        } catch (Throwable t) {
            log("NOAUTH update/sign -> FAIL " + err(t));
        }
    }

    /** CONTROL ONLY: hardware P-256 key WITHOUT user auth, to prove DER/SPKI interop with host verification. Not an approval. */
    void signCtl(String msg) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        g.initialize(new KeyGenParameterSpec.Builder("ctl_p256", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).build());
        java.security.KeyPair kp = g.generateKeyPair();
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(msg.getBytes(StandardCharsets.UTF_8));
        byte[] sig = s.sign();
        log("CTL_NOAUTH_KEY pubSPKI_B64=" + Base64.encodeToString(kp.getPublic().getEncoded(), Base64.NO_WRAP));
        log("MSG_UTF8_B64=" + Base64.encodeToString(msg.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        log("SIG_DER_B64=" + Base64.encodeToString(sig, Base64.NO_WRAP));
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        ks.deleteEntry("ctl_p256");
    }

    void signBio(final String msg) throws Exception {
        BiometricManager bm = getSystemService(BiometricManager.class);
        log("CAN_AUTH strong=" + bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            + " weak=" + bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
            + " credential=" + bm.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            + " strong|credential=" + bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            + " (0=SUCCESS,11=NONE_ENROLLED,12=NO_HARDWARE,1=HW_UNAVAILABLE)");
        final android.app.KeyguardManager km = getSystemService(android.app.KeyguardManager.class);
        final android.os.Handler h = new android.os.Handler(getMainLooper());
        h.post(new Runnable() {
            int n = 0;
            @Override public void run() {
                if (km.isKeyguardLocked() || !hasWindowFocus()) {
                    if (n++ == 0) log("WAITING_FOR_UNLOCK (keyguard locked or no window focus)");
                    h.postDelayed(this, 500);
                    return;
                }
                try {
                    startPrompt(msg);
                } catch (Throwable t) {
                    log("BIO_RESULT ERROR_START " + err(t));
                    log("CMD_DONE signbio");
                }
            }
        });
    }

    void startPrompt(final String msg) throws Exception {
        final PrivateKey k = priv();
        final Signature s = newSig();
        s.initSign(k);
        log("BIO initSign OK; showing BiometricPrompt");
        BiometricPrompt bp = new BiometricPrompt.Builder(this)
            .setTitle("Gentle Remote spike 5")
            .setSubtitle("Approve test message")
            .setDescription(msg)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG
                | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build();
        CancellationSignal cs = new CancellationSignal();
        bp.authenticate(new BiometricPrompt.CryptoObject(s), cs, getMainExecutor(),
            new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                    try {
                        Signature as = r.getCryptoObject().getSignature();
                        as.update(msg.getBytes(StandardCharsets.UTF_8));
                        byte[] sig = as.sign();
                        log("BIO_RESULT SUCCESS authType=" + r.getAuthenticationType() + " (1=DEVICE_CREDENTIAL,2=BIOMETRIC)");
                        log("MSG_UTF8_B64=" + Base64.encodeToString(msg.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
                        log("SIG_DER_B64=" + Base64.encodeToString(sig, Base64.NO_WRAP));
                        // per-use proof: a second operation right after must NOT sign without a new prompt
                        try {
                            Signature s2 = newSig();
                            s2.initSign(priv());
                            s2.update(msg.getBytes(StandardCharsets.UTF_8));
                            byte[] sig2 = s2.sign();
                            log("REUSE_AFTER_AUTH second sign without new prompt -> UNEXPECTED SUCCESS len=" + sig2.length);
                        } catch (Throwable t) {
                            log("REUSE_AFTER_AUTH second sign without new prompt -> FAIL (per-use confirmed) " + err(t));
                        }
                        // the already-used Signature object must also be unusable for another message
                        try {
                            as.update("other".getBytes(StandardCharsets.UTF_8));
                            as.sign();
                            log("REUSE_SAME_OBJECT -> sign returned (operation object reuse works; new op begun by JCA reset)");
                        } catch (Throwable t) {
                            log("REUSE_SAME_OBJECT -> FAIL " + err(t));
                        }
                    } catch (Throwable t) {
                        log("BIO_RESULT SIGN_FAILED_AFTER_AUTH " + err(t));
                    }
                    log("CMD_DONE signbio");
                }

                @Override public void onAuthenticationError(int code, CharSequence m) {
                    log("BIO_RESULT ERROR code=" + code + " msg=" + m);
                    log("CMD_DONE signbio");
                }

                @Override public void onAuthenticationFailed() {
                    log("BIO_EVENT authentication failed (bad finger), prompt stays open");
                }

                @Override public void onAuthenticationHelp(int c, CharSequence m) {
                    log("BIO_EVENT help " + c + " " + m);
                }
            });
    }
}
