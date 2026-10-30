package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;
import jakarta.validation.constraints.NotNull;

import java.util.List;

public record EndpointPolicyRolesRequest(
        @NotNull List<String> roles
) {
    public EndpointPolicyRolesRequest {
        roles = RecordCopies.immutableList(roles);
    }
}

