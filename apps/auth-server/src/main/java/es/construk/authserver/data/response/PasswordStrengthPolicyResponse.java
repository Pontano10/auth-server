package es.construk.authserver.data.response;

public record PasswordStrengthPolicyResponse(
        int minLength,
        int maxLength,
        boolean requireUpper,
        boolean requireLower,
        boolean requireDigit,
        boolean requireSymbol,
        String allowedSymbols
) {
}

