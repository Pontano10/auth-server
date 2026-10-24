package es.construk.authserver.data.response;

import java.util.List;

public record SecurityRuleDto(
        String pathPattern,
        String httpMethod,           // "GET", "POST", ...
        List<String> authorities     // ["ROLE_SUPERADMIN", "ROLE_ADMIN", "ROLE_USER", ...]
) {}
