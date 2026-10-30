package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record AppAdminUsersUpdateRequest(
        List<String> userIds
) {
    public AppAdminUsersUpdateRequest {
        userIds = RecordCopies.immutableList(userIds);
    }
}

