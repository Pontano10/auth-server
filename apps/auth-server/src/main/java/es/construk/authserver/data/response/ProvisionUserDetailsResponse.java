package es.construk.authserver.data.response;

import java.util.List;

public record ProvisionUserDetailsResponse(
        String userId,
        String username,
        String email,
        Boolean requireMfa,
        String mfaMethod,
        List<String> roles
) {}
