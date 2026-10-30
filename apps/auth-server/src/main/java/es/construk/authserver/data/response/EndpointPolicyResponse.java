package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record EndpointPolicyResponse(
        Long id,
        Long audienceId,
        String httpMethod,
        String pathPattern,
        String description,
        boolean enabled,
        List<String> roles
) {
    public EndpointPolicyResponse {
        roles = RecordCopies.immutableList(roles);
    }
}
