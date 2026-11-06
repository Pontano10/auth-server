package es.construk.authserver.security;

/** Valores efectivos de seguridad para un cliente (ya resueltos y acotados por los topes globales). */
public record SecurityPolicy(
        int maxPwdAttempts, int maxMfaAttempts,
        int pwdHistorySize, int pwdMaxAgeDays,
        int lockPwdMinutes, int lockMfaMinutes,
        String contactEmail,
        boolean requireMfa
) {
    public SecurityPolicy(
            int maxPwdAttempts, int maxMfaAttempts, int pwdHistorySize, int pwdMaxAgeDays,
            int lockPwdMinutes, int lockMfaMinutes, String contactEmail) {
        this(maxPwdAttempts, maxMfaAttempts, pwdHistorySize, pwdMaxAgeDays, lockPwdMinutes,
                lockMfaMinutes, contactEmail, false);
    }
}
