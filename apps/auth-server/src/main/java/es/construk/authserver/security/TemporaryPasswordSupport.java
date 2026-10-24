package es.construk.authserver.security;

import java.time.Instant;

public final class TemporaryPasswordSupport {

    /**
     * Sentinel value used to mark a password as temporary.
     */
    public static final Instant TEMPORARY_PASSWORD_CHANGED_AT = Instant.EPOCH;

    private TemporaryPasswordSupport() {
    }

    public static Instant changedAtFor(boolean temporary) {
        return temporary ? TEMPORARY_PASSWORD_CHANGED_AT : Instant.now();
    }

    public static boolean isTemporary(Instant changedAt) {
        return TEMPORARY_PASSWORD_CHANGED_AT.equals(changedAt);
    }
}
