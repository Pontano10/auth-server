package es.construk.authserver.data.response;

public record SecurityPolicyConfigResponse(
        int maxPwdAttempts,
        int maxMfaAttempts,
        int pwdHistorySize,
        int pwdMaxAgeDays,
        int lockPwdMinutes,
        int lockMfaMinutes,
        String contactEmail,
        boolean requireMfa
) {
    public SecurityPolicyConfigResponse(
            int maxPwdAttempts, int maxMfaAttempts, int pwdHistorySize, int pwdMaxAgeDays,
            int lockPwdMinutes, int lockMfaMinutes, String contactEmail) {
        this(maxPwdAttempts, maxMfaAttempts, pwdHistorySize, pwdMaxAgeDays, lockPwdMinutes,
                lockMfaMinutes, contactEmail, false);
    }
}
