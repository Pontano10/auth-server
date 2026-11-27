package es.construk.authserver.data.request;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record GlobalSecurityPolicyUpdateRequest(
        @NotNull @Min(1) Integer maxPwdAttempts,
        @NotNull @Min(1) Integer maxMfaAttempts,
        @NotNull @Min(0) Integer pwdHistorySize,
        @NotNull @Min(0) Integer pwdMaxAgeDays,
        @NotNull @Min(0) Integer lockPwdMinutes,
        @NotNull @Min(0) Integer lockMfaMinutes,
        String contactEmail,

        @NotNull @Min(4) Integer pwdMinLength,
        @NotNull @Min(4) Integer pwdMaxLength,
        @NotNull Boolean pwdRequireUpper,
        @NotNull Boolean pwdRequireLower,
        @NotNull Boolean pwdRequireDigit,
        @NotNull Boolean pwdRequireSymbol,
        @NotBlank String pwdAllowedSymbols,

        // Guardarraíles (topes para aplicaciones y clientes); nulo conserva el valor actual.
        @Min(1) Integer guardAttemptsMin,
        @Min(1) Integer guardAttemptsMax,
        @Min(0) Integer guardLockMinutesMin,
        @Min(0) Integer guardLockMinutesMax,
        @Min(0) Integer guardMaxAgeDaysCap,
        Boolean guardRequireMfa,
        Boolean emailLoginEnabled,
        /** ASVS 6.3.6: may the mailed code act as second factor by default; null keeps it. */
        Boolean emailMfaEnabled
) {
    public GlobalSecurityPolicyUpdateRequest(
            Integer maxPwdAttempts, Integer maxMfaAttempts, Integer pwdHistorySize,
            Integer pwdMaxAgeDays, Integer lockPwdMinutes, Integer lockMfaMinutes,
            String contactEmail, Integer pwdMinLength, Integer pwdMaxLength,
            Boolean pwdRequireUpper, Boolean pwdRequireLower, Boolean pwdRequireDigit,
            Boolean pwdRequireSymbol, String pwdAllowedSymbols) {
        this(maxPwdAttempts, maxMfaAttempts, pwdHistorySize, pwdMaxAgeDays, lockPwdMinutes,
                lockMfaMinutes, contactEmail, pwdMinLength, pwdMaxLength, pwdRequireUpper,
                pwdRequireLower, pwdRequireDigit, pwdRequireSymbol, pwdAllowedSymbols,
                null, null, null, null, null, null, null, null);
    }
}

