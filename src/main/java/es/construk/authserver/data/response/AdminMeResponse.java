package es.construk.authserver.data.response;

import java.util.List;

public record AdminMeResponse(
        String userId,
        List<String> authorities
) {
}

