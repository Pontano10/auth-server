package es.construk.authserver.controller;

import es.construk.authserver.data.request.AdminUserCreateRequest;
import es.construk.authserver.data.request.AdminUserUpdateRequest;
import es.construk.authserver.data.request.UserRolesUpdateRequest;
import es.construk.authserver.data.response.AdminUserDetailsResponse;
import es.construk.authserver.data.response.AppRolesResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.service.AdminUserService;
import es.construk.authserver.service.AdminUsersService;
import jakarta.validation.Valid;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminUsersController {

  private final AdminUsersService adminUsersService;

  private final es.construk.authserver.service.PrivilegedStepUp stepUp;
  private final AdminUserService adminUserService;

  @GetMapping("/users")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public List<UserProfileResponse> listUsers() {
    return adminUsersService.listUsers();
  }

  @GetMapping("/users/page")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public PagedResponse<UserProfileResponse> listUsersPage(
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int size) {
    return adminUsersService.listUsersPage(q, page, size);
  }

  @GetMapping("/users/{userId}")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public AdminUserDetailsResponse getUser(@PathVariable String userId) {
    return adminUsersService.getUserDetails(userId);
  }

  @PostMapping("/users")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public UserProfileResponse createUser(@Valid @RequestBody AdminUserCreateRequest request) {
    return stepUp.execute("USER_CREATE", () -> adminUsersService.createUser(request));
  }

  @PutMapping("/users/{userId}")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public UserProfileResponse updateUser(
      @PathVariable String userId, @Valid @RequestBody AdminUserUpdateRequest request) {
    return stepUp.execute("USER_UPDATE", () -> adminUsersService.updateUser(userId, request));
  }

  @PostMapping("/users/{userId}/block")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public void blockUser(@PathVariable String userId) {
    adminUserService.blockUser(userId);
  }

  @PostMapping("/users/{userId}/unblock")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public void unblockUser(@PathVariable String userId) {
    adminUserService.unblockUser(userId);
  }

  @PutMapping("/apps/{appCode}/users/{userId}/roles")
  public AppRolesResponse setUserRoles(
      @PathVariable String appCode,
      @PathVariable String userId,
      @RequestBody UserRolesUpdateRequest request) {
    return stepUp.execute(
        "USER_ROLES_SET", () -> adminUsersService.setUserRoles(appCode, userId, request));
  }
}
