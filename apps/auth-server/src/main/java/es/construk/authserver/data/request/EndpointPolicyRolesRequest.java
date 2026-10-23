package es.construk.authserver.data.request;

import jakarta.validation.constraints.NotNull;

import java.util.List;

public record EndpointPolicyRolesRequest(
        @NotNull List<String> roles
) {}

