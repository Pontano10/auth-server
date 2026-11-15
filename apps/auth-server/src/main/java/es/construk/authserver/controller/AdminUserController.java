package es.construk.authserver.controller;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.data.request.UserPasswordChangeRequest;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.ProvisionUserDetailsResponse;
import es.construk.authserver.data.response.ProvisionUserResponse;
import es.construk.authserver.data.response.UserSummaryResponse;
import es.construk.authserver.service.AdminUserQueryService;
import es.construk.authserver.service.AdminUserService;
import es.construk.authserver.service.AppManagementAccessService;
import es.construk.authserver.service.PrivilegedStepUp;
import es.construk.authserver.service.ProvisioningService;
import jakarta.validation.Valid;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminUserController {

  private final ProvisioningService provisioningService;
  private final AdminUserService adminUserService;
  private final PrivilegedStepUp stepUp;
  private final AdminUserQueryService adminUserQueryService;
  private final AppManagementAccessService appManagementAccessService;

  @GetMapping("/apps/{appCode}/users")
  public List<UserSummaryResponse> listUsers(@PathVariable String appCode) {
    appManagementAccessService.requireCanManageApp(appCode);
    return adminUserQueryService.listUsersByApp(appCode);
  }

  @GetMapping("/apps/{appCode}/users/page")
  public PagedResponse<UserSummaryResponse> listUsersPage(
      @PathVariable String appCode,
      @RequestParam(required = false) String q,
      @RequestParam(required = false) String role,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int size) {
    appManagementAccessService.requireCanManageApp(appCode);
    return adminUserQueryService.listUsersByAppPage(appCode, q, role, page, size);
  }

  @PostMapping("/apps/{appCode}/users")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public ProvisionUserResponse createOrUpdateUser(
      @PathVariable String appCode, @Valid @RequestBody ProvisionUserRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    return stepUp.execute("ADMIN_USER_PROVISION", () -> provisioningService.provisionUser(appCode, req));
  }

  /** Request body of the lookup: the identifier travels in the body, never in the URL. */
  public record UserLookupRequest(String identifier) {}

  /** Exact search of an existing account by email or username, to add it to the app. */
  @PostMapping("/apps/{appCode}/users/lookup")
  public UserSummaryResponse lookupUser(
      @PathVariable String appCode, @RequestBody UserLookupRequest request) {
    appManagementAccessService.requireCanManageApp(appCode);
    return adminUserQueryService.lookupForApp(appCode, request.identifier());
  }

  @GetMapping("/apps/{appCode}/users/{userId}")
  public ProvisionUserDetailsResponse getUser(
      @PathVariable String appCode, @PathVariable String userId) {
    appManagementAccessService.requireCanManageApp(appCode);
    return provisioningService.getUser(appCode, userId);
  }

  @PostMapping("/apps/{appCode}/users/{userId}/block")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public void blockUser(@PathVariable String appCode, @PathVariable String userId) {
    appManagementAccessService.requireCanManageApp(appCode);
    adminUserService.blockUser(userId);
  }

  @PostMapping("/apps/{appCode}/users/{userId}/unblock")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public void unblockUser(@PathVariable String appCode, @PathVariable String userId) {
    appManagementAccessService.requireCanManageApp(appCode);
    adminUserService.unblockUser(userId);
  }

  @PostMapping("/apps/{appCode}/users/{userId}/password")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public void changePassword(
      @PathVariable String appCode,
      @PathVariable String userId,
      @Valid @RequestBody UserPasswordChangeRequest request) {
    appManagementAccessService.requireCanManageApp(appCode);
    stepUp.execute(
        "ADMIN_PASSWORD_CHANGE",
        () -> {
          adminUserService.changePassword(userId, request.password(), request.temporary(), appCode);
          return null;
        });
  }
}
