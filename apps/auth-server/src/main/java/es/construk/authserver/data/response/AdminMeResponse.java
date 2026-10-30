package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record AdminMeResponse(
        String userId,
        List<String> authorities
) {
    public AdminMeResponse {
        authorities = RecordCopies.immutableList(authorities);
    }
}

