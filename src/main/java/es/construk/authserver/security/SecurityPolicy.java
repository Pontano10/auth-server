package es.construk.authserver.security;

public record SecurityPolicy(
        int maxPwdAttempts, int maxMfaAttempts,
        int pwdHistorySize, int pwdMaxAgeDays,
        int lockPwdMinutes, int lockMfaMinutes,
        String contactEmail
) {
}
