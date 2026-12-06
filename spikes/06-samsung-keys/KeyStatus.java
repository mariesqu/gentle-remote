package dev.gentleremote.keyprobe;

import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.util.IdentityHashMap;

final class KeyStatus {
    static String statusFor(Throwable error) {
        IdentityHashMap<Throwable, Boolean> visited = new IdentityHashMap<>();
        while (error != null && visited.put(error, Boolean.TRUE) == null) {
            if (error instanceof NoSuchAlgorithmException || error instanceof InvalidAlgorithmParameterException
                || error instanceof UnsupportedOperationException
                || error.getClass().getName().equals("android.security.keystore.StrongBoxUnavailableException")) {
                return "unsupported";
            }
            error = error.getCause();
        }
        return "failed";
    }

    static boolean needsP256Fallback(boolean strongBox, boolean generated) {
        return strongBox && !generated;
    }
}
