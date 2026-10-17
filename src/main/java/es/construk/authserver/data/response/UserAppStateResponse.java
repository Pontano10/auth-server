package es.construk.authserver.data.response;

import java.time.Instant;

public record UserAppStateResponse(
        String appCode,
        Instant lastSuccessAt,
        int pwdAttempts,
        int mfaAttempts,
        Instant lockPwdUntil,
        Instant lockMfaUntil
) {}
