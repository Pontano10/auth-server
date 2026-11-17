package es.construk.authserver.controller;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.data.response.ProvisionUserDetailsResponse;
import es.construk.authserver.data.response.ProvisionUserResponse;
import es.construk.authserver.data.response.ProvisionUserSummaryResponse;
import es.construk.authserver.service.ProvisioningService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/provision")
@RequiredArgsConstructor
@PreAuthorize("@provisioningAccess.canAccessApp(authentication, #appCode)")
public class ProvisioningController {

  private final ProvisioningService provisioningService;

  @PostMapping("/apps/{appCode}/users")
  public ProvisionUserResponse createOrUpdateUser(
      @PathVariable String appCode, @Valid @RequestBody ProvisionUserRequest req) {
    return provisioningService.provisionUser(appCode, req);
  }

  @GetMapping("/apps/{appCode}/roles")
  public java.util.List<String> listRoles(@PathVariable String appCode) {
    return provisioningService.listRoleNames(appCode);
  }

  @GetMapping("/apps/{appCode}/users")
  @PreAuthorize(
      "@provisioningAccess.canAccessApp(authentication, #appCode)"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')")
  public java.util.List<ProvisionUserSummaryResponse> listUsers(@PathVariable String appCode) {
    return provisioningService.listUsers(appCode);
  }

  @GetMapping("/apps/{appCode}/users/{userId}")
  @PreAuthorize(
      "@provisioningAccess.canAccessApp(authentication, #appCode)"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')")
  public ProvisionUserDetailsResponse getUser(
      @PathVariable String appCode, @PathVariable String userId) {
    return provisioningService.getUser(appCode, userId);
  }
}
