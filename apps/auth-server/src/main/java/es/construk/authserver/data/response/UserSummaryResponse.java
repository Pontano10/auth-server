package es.construk.authserver.data.response;

import java.util.List;

public record UserSummaryResponse(
        String userId,
        String username,
        String email,
        boolean enabled,
        List<String> roles
) {}
