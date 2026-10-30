package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record UserRolesUpdateRequest(
        List<String> roles
) {
    public UserRolesUpdateRequest {
        roles = RecordCopies.immutableList(roles);
    }
}

