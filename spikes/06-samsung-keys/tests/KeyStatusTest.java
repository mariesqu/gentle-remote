package dev.gentleremote.keyprobe;

import android.security.KeyStoreException;
import android.security.keystore.StrongBoxUnavailableException;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;

public final class KeyStatusTest {
    private static void expect(String label, Object expected, Object actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected " + expected + ", got " + actual);
        }
    }

    public static void main(String[] args) {
        expect("algorithm", "unsupported", KeyStatus.statusFor(new NoSuchAlgorithmException()));
        expect("parameters", "unsupported", KeyStatus.statusFor(new InvalidAlgorithmParameterException()));
        expect("operation", "unsupported", KeyStatus.statusFor(new UnsupportedOperationException()));
        expect("wrapped parameters", "unsupported", KeyStatus.statusFor(
            new ProviderException(new InvalidAlgorithmParameterException())));
        expect("StrongBox", "unsupported", KeyStatus.statusFor(
            new ProviderException(new StrongBoxUnavailableException())));
        expect("unimplemented Keystore operation", "unsupported", KeyStatus.statusFor(
            new ProviderException(new KeyStoreException(KeyStoreException.ERROR_UNIMPLEMENTED))));
        expect("Keystore failure", "failed", KeyStatus.statusFor(
            new ProviderException(new KeyStoreException(KeyStoreException.ERROR_KEYSTORE_FAILURE))));
        expect("ambiguous incorrect usage", "failed", KeyStatus.statusFor(
            new ProviderException(new KeyStoreException(KeyStoreException.ERROR_INCORRECT_USAGE))));
        expect("bare provider", "failed", KeyStatus.statusFor(new ProviderException()));
        expect("indeterminate", "failed", KeyStatus.statusFor(new IllegalStateException()));
        expect("retain generated StrongBox result even if signing failed", false, KeyStatus.needsP256Fallback(true, true));
        expect("fallback after StrongBox generation failed", true, KeyStatus.needsP256Fallback(true, false));
        expect("no retry for default backend", false, KeyStatus.needsP256Fallback(false, false));
        expect("failed StrongBox plus unsupported fallback is indeterminate", true, KeyStatus.retainFailure("failed", "unsupported"));
        expect("retain measurements from generated fallback", true, KeyStatus.useFallbackMeasurements("failed", "unsupported", true));
        System.out.println("PASS JVM KeyStatus (15 assertions)");
    }
}
