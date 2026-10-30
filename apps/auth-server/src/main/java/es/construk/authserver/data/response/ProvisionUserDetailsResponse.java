package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record ProvisionUserDetailsResponse(
        String userId,
        String username,
        String email,
        Boolean requireMfa,
        String mfaMethod,
        List<String> roles
) {
    public ProvisionUserDetailsResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
