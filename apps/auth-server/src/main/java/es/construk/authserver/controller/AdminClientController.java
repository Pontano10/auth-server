package es.construk.authserver.controller;

import es.construk.authserver.data.request.ClientCreateRequest;
import es.construk.authserver.data.request.ClientUpdateRequest;
import es.construk.authserver.data.response.ClientResponse;
import es.construk.authserver.service.AdminAppService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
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
public class AdminClientController {

    private final AdminAppService adminAppService;

    private final es.construk.authserver.service.PrivilegedStepUp stepUp;

    @GetMapping("/apps/{appCode}/clients")
    public List<ClientResponse> listClients(@PathVariable String appCode) {
        return adminAppService.listClients(appCode);
    }

    @PostMapping("/apps/{appCode}/clients")
    public ClientResponse createClient(@PathVariable String appCode,
                                       @Valid @RequestBody ClientCreateRequest request) {
        return stepUp.execute("CLIENT_CREATE", () -> adminAppService.createClient(appCode, request));
    }

    @GetMapping("/clients/{clientId}")
    public ClientResponse getClient(@PathVariable String clientId) {
        return adminAppService.getClient(clientId);
    }

    @PutMapping("/clients/{clientId}")
    public ClientResponse updateClient(@PathVariable String clientId,
                                       @Valid @RequestBody ClientUpdateRequest request) {
        return stepUp.execute("CLIENT_UPDATE", () -> adminAppService.updateClient(clientId, request));
    }

    public record FirstPartyRequest(@jakarta.validation.constraints.NotNull Boolean firstParty) {}

    public record FirstPartyResponse(boolean firstParty) {}

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @GetMapping("/superadmin/clients/{clientId}/first-party")
    public FirstPartyResponse firstParty(@PathVariable String clientId) {
        return new FirstPartyResponse(adminAppService.isFirstParty(clientId));
    }

    /** Skips the consent screen of an own client; global superadministrator and step-up only. */
    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/clients/{clientId}/first-party")
    public FirstPartyResponse setFirstParty(@PathVariable String clientId,
                                            @Valid @RequestBody FirstPartyRequest request) {
        return stepUp.execute(
                "CLIENT_FIRST_PARTY_SET",
                () -> new FirstPartyResponse(
                        adminAppService.setFirstParty(clientId, request.firstParty())));
    }

    public record GroupModeRequest(
            @jakarta.validation.constraints.NotNull
            @jakarta.validation.constraints.Pattern(regexp = "ALL|SWITCH|CHOOSE") String groupMode) {}

    public record GroupModeResponse(String groupMode) {}

    /** Multigrupo (P2.22): how the client works with the person's groups. App administrators. */
    @GetMapping("/clients/{clientId}/group-mode")
    public GroupModeResponse groupMode(@PathVariable String clientId) {
        return new GroupModeResponse(adminAppService.getGroupMode(clientId).name());
    }

    @PutMapping("/clients/{clientId}/group-mode")
    public GroupModeResponse setGroupMode(@PathVariable String clientId,
                                          @Valid @RequestBody GroupModeRequest request) {
        return stepUp.execute(
                "CLIENT_GROUP_MODE_SET",
                () -> new GroupModeResponse(
                        adminAppService.setGroupMode(
                                clientId,
                                es.construk.authserver.jpa.entity.GroupMode.valueOf(request.groupMode()))
                                .name()));
    }

    public record DpopRequest(@jakarta.validation.constraints.NotNull Boolean dpopBoundAccessTokens) {}

    public record DpopResponse(boolean dpopBoundAccessTokens) {}

    /** DPoP (RFC 9449, ASVS 10.4.14): tokens bound to the client's key. App administrators. */
    @GetMapping("/clients/{clientId}/dpop")
    public DpopResponse dpop(@PathVariable String clientId) {
        return new DpopResponse(adminAppService.isDpopRequired(clientId));
    }

    @PutMapping("/clients/{clientId}/dpop")
    public DpopResponse setDpop(@PathVariable String clientId,
                                @Valid @RequestBody DpopRequest request) {
        return stepUp.execute(
                "CLIENT_DPOP_SET",
                () -> new DpopResponse(
                        adminAppService.setDpopRequired(clientId, request.dpopBoundAccessTokens())));
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @DeleteMapping("/superadmin/clients/{clientId}")
    public void deleteClient(@PathVariable String clientId) {
        stepUp.execute(
                "CLIENT_DELETE",
                () -> {
                    adminAppService.deleteClient(clientId);
                    return null;
                });
    }
}
