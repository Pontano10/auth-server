package es.construk.authserver.security;

public record PasswordStrengthPolicy(
        int minLength,
        int maxLength,
        boolean requireUpper,
        boolean requireLower,
        boolean requireDigit,
        boolean requireSymbol,
        String allowedSymbols
) {
}

