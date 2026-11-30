package es.construk.authserver.controller;

import es.construk.authserver.data.request.PersonalDataRequest;
import es.construk.authserver.data.request.PhotoRequest;
import es.construk.authserver.data.response.ConsentResponse;
import es.construk.authserver.data.response.OpSessionResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.PersonalDataResponse;
import es.construk.authserver.data.response.PhotoResponse;
import es.construk.authserver.service.AccountAccessService;
import es.construk.authserver.service.AdminConsentService;
import es.construk.authserver.service.AdminSessionService;
import es.construk.authserver.service.AdminUserQueryService;
import es.construk.authserver.service.AuthorizationRevocationService;
import es.construk.authserver.service.PersonalDataService;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

/**
 * API de cuenta (P2.27): el backend de una aplicación gestiona el perfil de la persona que inició
 * sesión, con el token de esa persona (scope {@code account}, audiencia de cuenta de su
 * aplicación). Datos personales, foto, sesiones y permisos dados a esta aplicación. Lo delicado
 * (contraseña, correo, MFA, passkeys, copia y borrado de la cuenta) no está aquí: se hace en las
 * páginas de Auth Server con vuelta a la aplicación ({@code /account/actions/…}).
 */
@RestController
@RequestMapping("/account/v1")
@RequiredArgsConstructor
public class AccountApiController {
  /**
   * Lo que la aplicación puede mostrar y editar en su pantalla de perfil. Cada dato de contacto
   * necesita su propio permiso (DA-33): el correo y su verificación solo van con el scope {@code
   * email}, y el teléfono solo con {@code phone}; sin él, el campo llega a {@code null}.
   */
  public record Profile(
      String username,
      String email,
      Boolean emailVerified,
      String displayName,
      String phone,
      String jobTitle,
      String locale,
      String timeZone,
      boolean hasPhoto,
      Instant updatedAt) {}

  private final AccountAccessService access;
  private final AdminUserQueryService users;
  private final PersonalDataService personalData;
  private final AdminSessionService sessions;
  private final AuthorizationRevocationService revocations;
  private final AdminConsentService consents;

  @GetMapping("/profile")
  public Profile profile(Authentication auth) {
    String userId = user(auth);
    return profile(auth, userId, personalData.get(userId));
  }

  /**
   * Campos opcionales; un valor vacío lo borra. Las mismas reglas que en el portal. Sin el scope
   * {@code phone} el teléfono ni se lee ni se cambia: enviarlo se rechaza y omitirlo lo conserva.
   */
  @PutMapping("/profile")
  public Profile updateProfile(@RequestBody PersonalDataRequest request, Authentication auth) {
    String userId = user(auth);
    boolean phoneScope = has(auth, "phone");
    if (!phoneScope && request.phone() != null) throw insufficientScope("phone");
    return profile(auth, userId, personalData.update(userId, request, !phoneScope));
  }

  /**
   * RFC 6750 §3.1: un 403 por scope insuficiente dice en {@code WWW-Authenticate} qué scope falta,
   * para que la aplicación pueda pedirlo en lugar de adivinar.
   */
  private static ResponseStatusException insufficientScope(String scope) {
    return new ResponseStatusException(HttpStatus.FORBIDDEN, "insufficient_scope") {
      @Override
      public HttpHeaders getHeaders() {
        var headers = new HttpHeaders();
        headers.add(
            HttpHeaders.WWW_AUTHENTICATE,
            "Bearer error=\"insufficient_scope\", scope=\"" + scope + "\"");
        return headers;
      }
    };
  }

  @GetMapping("/photo")
  public PhotoResponse photo(Authentication auth) {
    var photo = personalData.photo(user(auth));
    return new PhotoResponse(photo.contentType(), Base64.getEncoder().encodeToString(photo.data()));
  }

  /** PNG, JPEG o WebP en base64, hasta 40 KiB. */
  @PutMapping("/photo")
  public Profile setPhoto(@RequestBody PhotoRequest request, Authentication auth) {
    String userId = user(auth);
    byte[] data;
    try {
      data = Base64.getDecoder().decode(request.data() == null ? "" : request.data());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_photo");
    }
    personalData.setPhoto(userId, data);
    return profile(auth, userId, personalData.get(userId));
  }

  @DeleteMapping("/photo")
  public Profile deletePhoto(Authentication auth) {
    String userId = user(auth);
    personalData.deletePhoto(userId);
    return profile(auth, userId, personalData.get(userId));
  }

  /** Sesiones de navegador de la persona en Auth Server (todas las aplicaciones). */
  @GetMapping("/sessions")
  public PagedResponse<OpSessionResponse> sessions(
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int size,
      Authentication auth) {
    return sessions.devices(user(auth), page, size, current(auth));
  }

  @PostMapping("/sessions/{sessionId}/revoke")
  public ResponseEntity<Void> revokeSession(@PathVariable String sessionId, Authentication auth) {
    revocations.revokeOpSession(user(auth), sessionId);
    return ResponseEntity.noContent().build();
  }

  /**
   * Permisos que la persona dio a los clientes de <b>esta</b> aplicación. Los de otras
   * aplicaciones no se muestran aquí (minimización): se gestionan en Auth Server.
   */
  @GetMapping("/consents")
  public List<ConsentResponse> consents(Authentication auth) {
    String app = access.appCode(auth);
    return consents.listConsents(user(auth)).stream()
        .filter(c -> ownClient(app, c.clientId()))
        .toList();
  }

  @DeleteMapping("/consents/{clientId}")
  public ResponseEntity<Void> revokeConsent(@PathVariable String clientId, Authentication auth) {
    String userId = user(auth);
    if (!ownClient(access.appCode(auth), clientId))
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "not_found");
    consents.revokeConsent(userId, clientId);
    return ResponseEntity.noContent().build();
  }

  private boolean ownClient(String appCode, String clientId) {
    return access.belongsToApp(clientId, appCode);
  }

  private String user(Authentication auth) {
    String userId = access.userId(auth);
    // The chain already required a valid account token; a missing person is the same 401.
    if (userId == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid_token");
    return userId;
  }

  private AdminSessionService.CurrentSession current(Authentication auth) {
    return sessions.currentSession(
        auth instanceof BearerTokenAuthentication bearer ? bearer.getToken().getTokenValue() : null);
  }

  private static boolean has(Authentication auth, String scope) {
    return auth.getAuthorities().stream().anyMatch(a -> ("SCOPE_" + scope).equals(a.getAuthority()));
  }

  private Profile profile(Authentication auth, String userId, PersonalDataResponse data) {
    var p = users.profile(userId);
    boolean email = has(auth, "email");
    return new Profile(
        p.username(),
        email ? p.email() : null,
        email ? p.emailVerified() : null,
        data.displayName(),
        has(auth, "phone") ? data.phone() : null,
        data.jobTitle(),
        data.locale(),
        data.timeZone(),
        data.hasPhoto(),
        data.updatedAt());
  }
}
