package es.construk.authserver.controller;

import es.construk.authserver.data.request.GlobalSecurityPolicyUpdateRequest;
import es.construk.authserver.data.request.SecurityPolicyConfigRequest;
import es.construk.authserver.data.response.AppSecurityPolicyViewResponse;
import es.construk.authserver.data.response.GlobalSecurityPolicyResponse;
import es.construk.authserver.service.AdminSecurityPolicyService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminSecurityPolicyController {
    private final AdminSecurityPolicyService adminSecurityPolicyService;
    private final es.construk.authserver.service.PrivilegedStepUp stepUp;
    private final es.construk.authserver.service.MfaPolicyImpactService mfaImpact;

    /** «Exigir MFA» of the limits tightens the MFA policy: measured like a change in the MFA view. */
    private <T> T guarded(
            Boolean requireMfa, String scope, String code, java.util.function.Supplier<T> change) {
        return Boolean.TRUE.equals(requireMfa) ? mfaImpact.guarded(scope, code, change) : change.get();
    }

    @GetMapping("/superadmin/security-policy")
    public GlobalSecurityPolicyResponse getGlobalPolicy() {
        return adminSecurityPolicyService.getGlobalPolicy();
    }

    @PutMapping("/superadmin/security-policy")
    public GlobalSecurityPolicyResponse updateGlobalPolicy(@Valid @RequestBody GlobalSecurityPolicyUpdateRequest request) {
        return stepUp.execute(
                "SECURITY_POLICY_GLOBAL",
                () ->
                        guarded(
                                request.guardRequireMfa(),
                                "global",
                                null,
                                () -> adminSecurityPolicyService.updateGlobalPolicy(request)));
    }

    @GetMapping("/superadmin/apps/{appCode}/security-policy")
    public AppSecurityPolicyViewResponse getAppPolicy(@PathVariable String appCode) {
        return adminSecurityPolicyService.getAppPolicy(appCode);
    }

    @PutMapping("/superadmin/apps/{appCode}/security-policy")
    public AppSecurityPolicyViewResponse upsertAppOverride(@PathVariable String appCode,
                                                           @Valid @RequestBody SecurityPolicyConfigRequest request) {
        return stepUp.execute(
                "SECURITY_POLICY_APP",
                () ->
                        guarded(
                                request.requireMfa(),
                                "app",
                                appCode,
                                () -> adminSecurityPolicyService.upsertAppOverride(appCode, request)));
    }

    @DeleteMapping("/superadmin/apps/{appCode}/security-policy")
    public void deleteAppOverride(@PathVariable String appCode) {
        stepUp.execute(
                "SECURITY_POLICY_APP_DELETE",
                () -> {
                    adminSecurityPolicyService.deleteAppOverride(appCode);
                    return null;
                });
    }

    @GetMapping("/superadmin/clients/{clientId}/security-policy")
    public es.construk.authserver.data.response.ClientSecurityPolicyViewResponse getClientPolicy(
            @PathVariable String clientId) {
        return adminSecurityPolicyService.getClientPolicy(clientId);
    }

    @PutMapping("/superadmin/clients/{clientId}/security-policy")
    public es.construk.authserver.data.response.ClientSecurityPolicyViewResponse upsertClientOverride(
            @PathVariable String clientId,
            @Valid @RequestBody es.construk.authserver.data.request.ClientSecurityPolicyRequest request) {
        return stepUp.execute(
                "SECURITY_POLICY_CLIENT",
                () ->
                        guarded(
                                request.requireMfa(),
                                "client",
                                clientId,
                                () -> adminSecurityPolicyService.upsertClientOverride(clientId, request)));
    }

    @DeleteMapping("/superadmin/clients/{clientId}/security-policy")
    public void deleteClientOverride(@PathVariable String clientId) {
        stepUp.execute(
                "SECURITY_POLICY_CLIENT_DELETE",
                () -> {
                    adminSecurityPolicyService.deleteClientOverride(clientId);
                    return null;
                });
    }
}
