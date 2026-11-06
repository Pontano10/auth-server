package es.construk.authserver.data.response;

public record AppSecurityPolicyViewResponse(
        SecurityPolicyConfigResponse globalDefaults,
        SecurityPolicyConfigResponse appOverride,
        SecurityPolicyConfigResponse effective,
        boolean hasOverride,
        es.construk.authserver.security.PolicyGuardrails guardrails
) {
}
