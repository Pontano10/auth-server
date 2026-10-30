package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record AppRolesResponse(
        String appCode,
        List<String> roles
) {
    public AppRolesResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
