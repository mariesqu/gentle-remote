package dev.gentleremote.keyprobe;

import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.util.IdentityHashMap;

final class KeyStatus {
    // Android API 37 KeyStoreException.ERROR_UNIMPLEMENTED. ERROR_INCORRECT_USAGE
    // can also mean misuse of a specific key, so it is not a capability verdict.
    private static final int KEYSTORE_ERROR_UNIMPLEMENTED = 12;

    static String statusFor(Throwable error) {
        IdentityHashMap<Throwable, Boolean> visited = new IdentityHashMap<>();
        while (error != null && visited.put(error, Boolean.TRUE) == null) {
            if (error instanceof NoSuchAlgorithmException || error instanceof InvalidAlgorithmParameterException
                || error instanceof UnsupportedOperationException
                || error.getClass().getName().equals("android.security.keystore.StrongBoxUnavailableException")
                || isUnimplementedKeyStoreError(error)) {
                return "unsupported";
            }
            error = error.getCause();
        }
        return "failed";
    }

    private static boolean isUnimplementedKeyStoreError(Throwable error) {
        Class<?> type = error.getClass();
        if (!type.getName().equals("android.security.KeyStoreException")) return false;
        try {
            Object code = type.getMethod("getNumericErrorCode").invoke(error);
            return Integer.valueOf(KEYSTORE_ERROR_UNIMPLEMENTED).equals(code);
        } catch (ReflectiveOperationException | SecurityException unavailable) {
            return false;
        }
    }

    static boolean retainFailure(String first, String second) {
        return first.equals("failed") && second.equals("unsupported");
    }

    static boolean useFallbackMeasurements(String first, String second, boolean generated) {
        return generated || !retainFailure(first, second);
    }

    static boolean needsP256Fallback(boolean strongBox, boolean generated) {
        return strongBox && !generated;
    }
}
