package es.construk.authserver.controller;

import es.construk.authserver.data.response.AppRolesResponse;
import es.construk.authserver.data.response.ConsentResponse;
import es.construk.authserver.data.response.OpSessionResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.SessionResponse;
import es.construk.authserver.data.response.SessionRevocationResponse;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.service.AdminConsentService;
import es.construk.authserver.service.AdminSessionService;
import es.construk.authserver.service.AdminUserQueryService;
import es.construk.authserver.service.AuthorizationRevocationService;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.bind.annotation.DeleteMapping;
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
public class AdminUserSelfController {

  private final AdminSessionService adminSessionService;
  private final AuthorizationRevocationService revocations;
  private final AdminConsentService adminConsentService;
  private final AdminUserQueryService adminUserQueryService;
  private final es.construk.authserver.service.AccountActionService accountActions;

  /**
   * P2.27: el portal comprueba la vuelta a la aplicación que abrió el perfil antes de mostrar el
   * botón «Volver a…». Solo la propia persona; una dirección no registrada da 404.
   */
  @GetMapping("/user/{userId}/return-target")
  @PreAuthorize("@userIdentityAccess.isOwner(authentication, #userId)")
  public es.construk.authserver.service.AccountActionService.ReturnTarget returnTarget(
      @PathVariable String userId,
      @RequestParam("client_id") String clientId,
      @RequestParam("return_to") String returnTo) {
    return accountActions
        .returnTarget(clientId, returnTo)
        .orElseThrow(
            () ->
                new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "not_found"));
  }

  private static final String OWNER_OR_ADMIN =
      "hasAuthority('ROLE_GLOBAL_superadmin')"
          + " or @userIdentityAccess.isOwner(authentication, #userId)";

  @GetMapping("/user/{userId}/profile")
  @PreAuthorize(OWNER_OR_ADMIN)
  public UserProfileResponse profile(@PathVariable String userId) {
    return adminUserQueryService.profile(userId);
  }

  @GetMapping("/user/{userId}/roles")
  @PreAuthorize(OWNER_OR_ADMIN)
  public List<AppRolesResponse> roles(@PathVariable String userId) {
    return adminUserQueryService.rolesByUser(userId);
  }

  @GetMapping("/user/{userId}/sessions")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PagedResponse<SessionResponse> listSessions(
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int size,
      Authentication authentication) {
    return adminSessionService.sessions(userId, page, size, current(authentication));
  }

  @GetMapping("/user/{userId}/op-sessions")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PagedResponse<OpSessionResponse> listDevices(
      @PathVariable String userId,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int size,
      Authentication authentication) {
    return adminSessionService.devices(userId, page, size, current(authentication));
  }

  @PostMapping("/user/{userId}/sessions/{sessionId}/revoke")
  @PreAuthorize(OWNER_OR_ADMIN)
  public SessionRevocationResponse revokeSession(
      @PathVariable String userId, @PathVariable String sessionId, Authentication authentication) {
    var current = current(authentication);
    adminSessionService.revokeSession(userId, sessionId);
    return new SessionRevocationResponse(
        current != null && userId.equals(current.userId()) && sessionId.equals(current.familyId()));
  }

  @PostMapping("/user/{userId}/op-sessions/{sessionId}/revoke")
  @PreAuthorize(OWNER_OR_ADMIN)
  public SessionRevocationResponse revokeDevice(
      @PathVariable String userId, @PathVariable String sessionId, Authentication authentication) {
    var current = current(authentication);
    revocations.revokeOpSession(userId, sessionId);
    return new SessionRevocationResponse(
        current != null
            && userId.equals(current.userId())
            && sessionId.equals(current.opSessionId()));
  }

  /** Owner or admin names a browser session (device, place...) to recognise it later. */
  @PutMapping("/user/{userId}/op-sessions/{sessionId}/description")
  @PreAuthorize(OWNER_OR_ADMIN)
  public Map<String, String> describeDevice(
      @PathVariable String userId,
      @PathVariable String sessionId,
      @RequestBody Map<String, String> body) {
    var saved = adminSessionService.describeDevice(userId, sessionId, body.get("description"));
    var result = new java.util.HashMap<String, String>();
    result.put("description", saved);
    return result;
  }

  @PostMapping("/user/{userId}/sessions/revoke-all")
  @PreAuthorize(OWNER_OR_ADMIN)
  public SessionRevocationResponse revokeAll(
      @PathVariable String userId, Authentication authentication) {
    var current = current(authentication);
    revocations.revokeAllSessions(userId);
    return new SessionRevocationResponse(current != null && userId.equals(current.userId()));
  }

  private AdminSessionService.CurrentSession current(Authentication authentication) {
    return adminSessionService.currentSession(
        authentication instanceof BearerTokenAuthentication bearer
            ? bearer.getToken().getTokenValue()
            : null);
  }

  @GetMapping("/user/{userId}/consents")
  @PreAuthorize(OWNER_OR_ADMIN)
  public List<ConsentResponse> listConsents(@PathVariable String userId) {
    return adminConsentService.listConsents(userId);
  }

  @DeleteMapping("/user/{userId}/consents/{clientId}")
  @PreAuthorize(OWNER_OR_ADMIN)
  public void revokeConsent(@PathVariable String userId, @PathVariable String clientId) {
    adminConsentService.revokeConsent(userId, clientId);
  }
}
