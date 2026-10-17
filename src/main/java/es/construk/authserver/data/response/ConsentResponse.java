package es.construk.authserver.data.response;

import java.time.Instant;
import java.util.List;

public record ConsentResponse(
        String id,
        String clientId,
        List<String> scopes,
        Instant createdAt
) {}
