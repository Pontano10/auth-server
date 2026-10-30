package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record UserSummaryResponse(
        String userId,
        String username,
        String email,
        boolean enabled,
        List<String> roles
) {
    public UserSummaryResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
