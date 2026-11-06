package es.construk.authserver.data.response;

import es.construk.authserver.data.request.ClientSecurityPolicyRequest;

/** {@code override} contiene solo lo que el cliente fija; lo demás se hereda de su aplicación. */
public record ClientSecurityPolicyViewResponse(
        SecurityPolicyConfigResponse appEffective,
        ClientSecurityPolicyRequest override,
        SecurityPolicyConfigResponse effective,
        boolean hasOverride,
        es.construk.authserver.security.PolicyGuardrails guardrails
) {
}
