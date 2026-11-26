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
  private final es.construk.authserver.service.MachineAdminService machineAdmin;
  private final es.construk.authserver.web.MachineWriteLimiter limiter;

  /**
   * Alta o edición. Con Basic (clientes de aprovisionamiento declarados) sigue igual; con token de
   * máquina y scope {@code users.write} (P2.23) no admite contraseña temporal y cuenta en el
   * presupuesto de escrituras.
   */
  @PostMapping("/apps/{appCode}/users")
  @PreAuthorize(
      "@provisioningAccess.canAccessApp(authentication, #appCode)"
          + " or @machineAccess.can(authentication, #appCode, 'users.write')")
  public org.springframework.http.ResponseEntity<ProvisionUserResponse> createOrUpdateUser(
      @PathVariable String appCode,
      @Valid @RequestBody ProvisionUserRequest req,
      org.springframework.security.core.Authentication auth) {
    if (auth
        instanceof org.springframework.security.oauth2.server.resource.authentication
            .BearerTokenAuthentication)
      return limiter.run(
          auth,
          appCode,
          () -> org.springframework.http.ResponseEntity.ok(machineAdmin.provision(appCode, req)));
    return org.springframework.http.ResponseEntity.ok(provisioningService.provisionUser(appCode, req));
  }

  @GetMapping("/apps/{appCode}/roles")
  @PreAuthorize(
      "@provisioningAccess.canAccessApp(authentication, #appCode)"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')"
          + " or @machineAccess.can(authentication, #appCode, 'users.roles')")
  public java.util.List<String> listRoles(@PathVariable String appCode) {
    return provisioningService.listRoleNames(appCode);
  }

  @GetMapping("/apps/{appCode}/users")
  @PreAuthorize(
      "@provisioningAccess.canAccessApp(authentication, #appCode)"
          + " or @machineAccess.can(authentication, #appCode, 'users.read')")
  public org.springframework.http.ResponseEntity<java.util.List<ProvisionUserSummaryResponse>>
      listUsers(
          @PathVariable String appCode,
          @RequestParam(value = "q", required = false) String q,
          @RequestParam(value = "limit", required = false) Integer limit,
          @RequestParam(value = "offset", required = false) Integer offset) {
    var all = provisioningService.listUsers(appCode);
    // Sin parámetros, la lista completa de siempre. Con q/limit/offset (P2.23), una página y el total.
    if (q == null && limit == null && offset == null)
      return org.springframework.http.ResponseEntity.ok(all);
    String needle = q == null ? "" : q.strip().toLowerCase(java.util.Locale.ROOT);
    if (needle.length() > 100)
      throw new org.springframework.web.server.ResponseStatusException(
          org.springframework.http.HttpStatus.BAD_REQUEST, "invalid_q");
    int size = limit == null ? 100 : limit;
    int from = offset == null ? 0 : offset;
    if (size < 1 || size > 500 || from < 0)
      throw new org.springframework.web.server.ResponseStatusException(
          org.springframework.http.HttpStatus.BAD_REQUEST, "invalid_page");
    var matching =
        all.stream()
            .filter(
                u ->
                    needle.isEmpty()
                        || contains(u.username(), needle)
                        || contains(u.email(), needle))
            .toList();
    var page = matching.stream().skip(from).limit(size).toList();
    return org.springframework.http.ResponseEntity.ok()
        .header("X-Total-Count", Integer.toString(matching.size()))
        .body(page);
  }

  private static boolean contains(String value, String needle) {
    return value != null && value.toLowerCase(java.util.Locale.ROOT).contains(needle);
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
