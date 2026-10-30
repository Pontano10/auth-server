package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record ProvisionUserResponse(
        String userId,
        String username,
        String email,
        List<String> roles
) {
    public ProvisionUserResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
