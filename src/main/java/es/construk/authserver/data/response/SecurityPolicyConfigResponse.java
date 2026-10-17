package es.construk.authserver.data.response;

public record SecurityPolicyConfigResponse(
        int maxPwdAttempts,
        int maxMfaAttempts,
        int pwdHistorySize,
        int pwdMaxAgeDays,
        int lockPwdMinutes,
        int lockMfaMinutes,
        String contactEmail
) {
}

