package es.construk.authserver.data.response;

public record GlobalSecurityPolicyResponse(
        int maxPwdAttempts,
        int maxMfaAttempts,
        int pwdHistorySize,
        int pwdMaxAgeDays,
        int lockPwdMinutes,
        int lockMfaMinutes,
        String contactEmail,

        int pwdMinLength,
        int pwdMaxLength,
        boolean pwdRequireUpper,
        boolean pwdRequireLower,
        boolean pwdRequireDigit,
        boolean pwdRequireSymbol,
        String pwdAllowedSymbols,

        es.construk.authserver.security.PolicyGuardrails guardrails,
        boolean emailLoginEnabled,
        boolean emailMfaEnabled
) {
}

