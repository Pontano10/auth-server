package es.construk.authserver.data.request;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

/**
 * Límites propios de una aplicación. {@code pwdHistorySize} se acepta por compatibilidad pero se
 * ignora: el historial pertenece a la contraseña y es siempre el global.
 */
public record SecurityPolicyConfigRequest(
        @NotNull @Min(1) Integer maxPwdAttempts,
        @NotNull @Min(1) Integer maxMfaAttempts,
        @Min(0) Integer pwdHistorySize,
        @NotNull @Min(0) Integer pwdMaxAgeDays,
        @NotNull @Min(0) Integer lockPwdMinutes,
        @NotNull @Min(0) Integer lockMfaMinutes,
        String contactEmail,
        Boolean requireMfa
) {
    public SecurityPolicyConfigRequest(
            Integer maxPwdAttempts, Integer maxMfaAttempts, Integer pwdHistorySize,
            Integer pwdMaxAgeDays, Integer lockPwdMinutes, Integer lockMfaMinutes,
            String contactEmail) {
        this(maxPwdAttempts, maxMfaAttempts, pwdHistorySize, pwdMaxAgeDays, lockPwdMinutes,
                lockMfaMinutes, contactEmail, null);
    }
}
