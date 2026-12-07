package android.security;

// JVM fixture with the Android exception's binary name and API 33+ getter.
public final class KeyStoreException extends Exception {
    public static final int ERROR_KEYSTORE_FAILURE = 11;
    public static final int ERROR_UNIMPLEMENTED = 12;
    public static final int ERROR_INCORRECT_USAGE = 13;
    private final int code;

    public KeyStoreException(int code) {
        this.code = code;
    }

    public int getNumericErrorCode() {
        return code;
    }
}
