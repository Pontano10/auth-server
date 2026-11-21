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
        List<String> roles,
        // P2.15, additive: blocked in this app (enabled is the whole account).
        Boolean appBlocked
) {
    public ProvisionUserSummaryResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
