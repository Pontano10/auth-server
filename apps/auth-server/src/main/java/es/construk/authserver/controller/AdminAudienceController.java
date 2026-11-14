package es.construk.authserver.controller;

import es.construk.authserver.data.request.AudienceCreateRequest;
import es.construk.authserver.data.request.ClientAudienceUpdateRequest;
import es.construk.authserver.data.request.ClientAudiencesUpdateRequest;
import es.construk.authserver.data.request.EndpointPolicyRolesRequest;
import es.construk.authserver.data.request.EndpointPolicyUpsertRequest;
import es.construk.authserver.data.response.AudienceResponse;
import es.construk.authserver.data.response.EndpointPolicyResponse;
import es.construk.authserver.service.AdminAudienceService;
import es.construk.authserver.service.PrivilegedStepUp;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminAudienceController {

    private final AdminAudienceService adminAudienceService;
    private final PrivilegedStepUp stepUp;

    @GetMapping("/apps/{appCode}/audiences")
    public List<AudienceResponse> listAudiences(@PathVariable String appCode) {
        return adminAudienceService.listAudiences(appCode);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PostMapping("/superadmin/apps/{appCode}/audiences")
    public AudienceResponse createAudience(@PathVariable String appCode,
                                          @Valid @RequestBody AudienceCreateRequest request) {
        return adminAudienceService.createAudience(appCode, request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/audiences/{audienceId}")
    public AudienceResponse updateAudience(@PathVariable String appCode,
                                          @PathVariable Long audienceId,
                                          @Valid @RequestBody AudienceCreateRequest request) {
        return adminAudienceService.updateAudience(appCode, audienceId, request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @DeleteMapping("/superadmin/apps/{appCode}/audiences/{audienceId}")
    public void deleteAudience(@PathVariable String appCode,
                               @PathVariable Long audienceId) {
        adminAudienceService.deleteAudience(appCode, audienceId);
    }

    @GetMapping("/apps/{appCode}/audiences/{audienceId}/endpoint-policies")
    public List<EndpointPolicyResponse> listEndpointPolicies(@PathVariable String appCode,
                                                            @PathVariable Long audienceId) {
        return adminAudienceService.listEndpointPolicies(appCode, audienceId);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PostMapping("/superadmin/apps/{appCode}/audiences/{audienceId}/endpoint-policies")
    public EndpointPolicyResponse createEndpointPolicy(@PathVariable String appCode,
                                                       @PathVariable Long audienceId,
                                                       @Valid @RequestBody EndpointPolicyUpsertRequest request) {
        return stepUp.execute("ENDPOINT_POLICY_CREATE",
                () -> adminAudienceService.createEndpointPolicy(appCode, audienceId, request));
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/audiences/{audienceId}/endpoint-policies/{endpointPolicyId}")
    public EndpointPolicyResponse updateEndpointPolicy(@PathVariable String appCode,
                                                       @PathVariable Long audienceId,
                                                       @PathVariable Long endpointPolicyId,
                                                       @Valid @RequestBody EndpointPolicyUpsertRequest request) {
        return stepUp.execute("ENDPOINT_POLICY_UPDATE",
                () -> adminAudienceService.updateEndpointPolicy(appCode, audienceId, endpointPolicyId, request));
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @DeleteMapping("/superadmin/apps/{appCode}/audiences/{audienceId}/endpoint-policies/{endpointPolicyId}")
    public void deleteEndpointPolicy(@PathVariable String appCode,
                                     @PathVariable Long audienceId,
                                     @PathVariable Long endpointPolicyId) {
        stepUp.execute("ENDPOINT_POLICY_DELETE", () -> {
            adminAudienceService.deleteEndpointPolicy(appCode, audienceId, endpointPolicyId);
            return null;
        });
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/endpoint-policies/{endpointPolicyId}/roles")
    public EndpointPolicyResponse setEndpointPolicyRoles(@PathVariable String appCode,
                                                         @PathVariable Long endpointPolicyId,
                                                         @Valid @RequestBody EndpointPolicyRolesRequest request) {
        return stepUp.execute("ENDPOINT_POLICY_ROLES_SET",
                () -> adminAudienceService.setEndpointPolicyRoles(appCode, endpointPolicyId, request));
    }

    @GetMapping("/apps/{appCode}/clients/{clientId}/audience")
    public ResponseEntity<AudienceResponse> clientAudience(@PathVariable String appCode,
                                                           @PathVariable String clientId) {
        AudienceResponse response = adminAudienceService.clientAudience(appCode, clientId);
        return response == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(response);
    }

    @GetMapping("/apps/{appCode}/clients/{clientId}/audiences")
    public List<AudienceResponse> clientAudiences(@PathVariable String appCode,
                                                  @PathVariable String clientId) {
        return adminAudienceService.clientAudiences(appCode, clientId);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/clients/{clientId}/audience")
    public ResponseEntity<AudienceResponse> setClientAudience(@PathVariable String appCode,
                                                              @PathVariable String clientId,
                                                              @RequestBody ClientAudienceUpdateRequest request) {
        AudienceResponse response = stepUp.execute("CLIENT_AUDIENCES_SET",
                () -> adminAudienceService.setClientAudience(appCode, clientId, request));
        return response == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(response);
    }

    @PutMapping("/apps/{appCode}/clients/{clientId}/audience")
    public ResponseEntity<AudienceResponse> setClientAudienceForAdmin(@PathVariable String appCode,
                                                                      @PathVariable String clientId,
                                                                      @RequestBody ClientAudienceUpdateRequest request) {
        AudienceResponse response = stepUp.execute("CLIENT_AUDIENCES_SET",
                () -> adminAudienceService.setClientAudience(appCode, clientId, request));
        return response == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(response);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/clients/{clientId}/audiences")
    public List<AudienceResponse> setClientAudiences(@PathVariable String appCode,
                                                     @PathVariable String clientId,
                                                     @RequestBody ClientAudiencesUpdateRequest request) {
        return stepUp.execute("CLIENT_AUDIENCES_SET",
                () -> adminAudienceService.setClientAudiences(appCode, clientId, request));
    }

    @PutMapping("/apps/{appCode}/clients/{clientId}/audiences")
    public List<AudienceResponse> setClientAudiencesForAdmin(@PathVariable String appCode,
                                                             @PathVariable String clientId,
                                                             @RequestBody ClientAudiencesUpdateRequest request) {
        return stepUp.execute("CLIENT_AUDIENCES_SET",
                () -> adminAudienceService.setClientAudiences(appCode, clientId, request));
    }
}
