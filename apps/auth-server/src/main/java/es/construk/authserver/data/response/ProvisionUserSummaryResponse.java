package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record ProvisionUserSummaryResponse(
        String userId,
        String username,
        String email,
        Boolean enabled,
        Boolean requireMfa,
        String mfaMethod,
        List<String> roles
) {
    public ProvisionUserSummaryResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
