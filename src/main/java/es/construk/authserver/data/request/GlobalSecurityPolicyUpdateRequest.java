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
        @NotBlank String pwdAllowedSymbols
) {
}

