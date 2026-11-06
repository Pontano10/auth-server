package es.construk.authserver.data.request;

import jakarta.validation.constraints.Min;

/** Límites propios de un cliente; un campo nulo hereda el valor de la aplicación. */
public record ClientSecurityPolicyRequest(
        @Min(1) Integer maxPwdAttempts,
        @Min(1) Integer maxMfaAttempts,
        @Min(0) Integer pwdMaxAgeDays,
        @Min(0) Integer lockPwdMinutes,
        @Min(0) Integer lockMfaMinutes,
        Boolean requireMfa
) {
}
