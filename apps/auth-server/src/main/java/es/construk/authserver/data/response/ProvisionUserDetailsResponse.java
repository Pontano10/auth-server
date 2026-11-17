package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record ProvisionUserDetailsResponse(
        String userId,
        String username,
        String email,
        Boolean requireMfa,
        String mfaMethod,
        List<String> roles,
        // Additive (P2.15): account state and the block in this app, to reconcile lost events.
        Boolean enabled,
        Boolean appBlocked
) {
    public ProvisionUserDetailsResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
