package es.construk.authserver.security;

import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;

/** Topes globales (guardarraíles) para los ajustes de aplicaciones y clientes. */
public record PolicyGuardrails(
        int attemptsMin, int attemptsMax, int lockMinutesMin, int lockMinutesMax,
        int maxAgeDaysCap, boolean requireMfa) {

    public static final PolicyGuardrails DEFAULTS = new PolicyGuardrails(1, 100, 0, 10080, 0, false);

    public static PolicyGuardrails of(GlobalSecurityPolicyEntity e) {
        return new PolicyGuardrails(
                e.getGuardAttemptsMin(), e.getGuardAttemptsMax(), e.getGuardLockMinutesMin(),
                e.getGuardLockMinutesMax(), e.getGuardMaxAgeDaysCap(), e.isGuardRequireMfa());
    }

    public int attempts(int v) { return Math.max(attemptsMin, Math.min(attemptsMax, v)); }

    public int lockMinutes(int v) { return Math.max(lockMinutesMin, Math.min(lockMinutesMax, v)); }

    /** 0 significa «no caduca»; con tope, una caducidad 0 o mayor que el tope pasa a ser el tope. */
    public int maxAgeDays(int v) {
        if (maxAgeDaysCap <= 0) return v;
        return v <= 0 ? maxAgeDaysCap : Math.min(v, maxAgeDaysCap);
    }

    /** Mensaje del primer valor fuera de los topes, o null si todos están dentro. */
    public String violation(Integer pwdAttempts, Integer mfaAttempts, Integer lockPwd, Integer lockMfa,
                            Integer maxAge, Boolean requireMfaValue) {
        if (outside(pwdAttempts, attemptsMin, attemptsMax)) return "maxPwdAttempts fuera de los topes globales";
        if (outside(mfaAttempts, attemptsMin, attemptsMax)) return "maxMfaAttempts fuera de los topes globales";
        if (outside(lockPwd, lockMinutesMin, lockMinutesMax)) return "lockPwdMinutes fuera de los topes globales";
        if (outside(lockMfa, lockMinutesMin, lockMinutesMax)) return "lockMfaMinutes fuera de los topes globales";
        if (maxAge != null && maxAgeDaysCap > 0 && (maxAge <= 0 || maxAge > maxAgeDaysCap))
            return "pwdMaxAgeDays supera el tope global de " + maxAgeDaysCap + " días";
        if (requireMfa && Boolean.FALSE.equals(requireMfaValue))
            return "El ámbito global exige MFA en todas las aplicaciones";
        return null;
    }

    private static boolean outside(Integer v, int min, int max) {
        return v != null && (v < min || v > max);
    }
}
