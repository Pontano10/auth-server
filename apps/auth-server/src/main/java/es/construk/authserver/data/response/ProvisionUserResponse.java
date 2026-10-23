package es.construk.authserver.data.response;

import java.util.List;

public record ProvisionUserResponse(
        String userId,
        String username,
        String email,
        List<String> roles
) {}
