package es.construk.authserver.bff;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** `/logout` (the portal) and `/backchannel-logout` (the OP) of the portal-admin BFF. */
@Slf4j
@RestController
@RequestMapping(BffPortalAdminProperties.PATH)
public class BffLogoutController {
  static final int MAX_SEEN_JTI = 10_000;

  private final BffPortalAdminProperties properties;
  private final BffSessionStore sessions;
  private final BffOidcClient oidc;
  private final Map<String, Instant> seenJti = new ConcurrentHashMap<>();

  public BffLogoutController(
      BffPortalAdminProperties properties, BffSessionStore sessions, BffOidcClient oidc) {
    this.properties = properties;
    this.sessions = sessions;
    this.oidc = oidc;
  }

  /**
   * Ends the BFF session: revokes the refresh token, destroys the session and returns the OP
   * end-session URL for the browser to visit.
   */
  @PostMapping("/logout")
  public ResponseEntity<Map<String, String>> logout(
      HttpServletRequest request, HttpServletResponse response) {
    if (!properties.isEnabled()) return ResponseEntity.notFound().build();
    Optional<String> rawId = BffCookies.read(request, BffCookies.SESSION);
    Optional<BffSession> session = rawId.flatMap(sessions::find);
    if (session.isPresent()
        ? !BffCsrf.valid(request, session.get(), properties.getOrigin())
        : !BffCsrf.sameOrigin(request, properties.getOrigin())) {
      return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
    }
    String target = properties.postLogoutRedirectUri();
    if (session.isPresent()) {
      sessions.delete(rawId.get());
      oidc.revokeRefreshToken(session.get().tokens().refreshToken());
      target = endSessionUrl(session.get());
    }
    BffCookies.clearSession(response);
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("logoutUrl", target));
  }

  /** OIDC Back-Channel Logout: no cookie and no CSRF, the logout token is the credential. */
  @PostMapping(value = "/backchannel-logout", consumes = "application/x-www-form-urlencoded")
  public ResponseEntity<Map<String, String>> backchannel(
      @RequestParam(name = "logout_token", required = false) String logoutToken) {
    if (!properties.isEnabled()) return ResponseEntity.notFound().build();
    if (logoutToken == null || logoutToken.length() > 16_384) return invalid("missing token");
    JWTClaimsSet claims;
    try {
      claims = oidc.validateLogoutToken(logoutToken);
    } catch (BffOidcClient.OidcException ex) {
      return invalid(ex.getMessage());
    }
    Instant keepUntil =
        claims.getExpirationTime() == null
            ? claims.getIssueTime().toInstant().plusSeconds(600)
            : claims.getExpirationTime().toInstant().plusSeconds(BffOidcClient.CLOCK_SKEW_SECONDS);
    purgeSeen();
    if (seenJti.size() >= MAX_SEEN_JTI) return invalid("replay cache full");
    if (seenJti.putIfAbsent(claims.getJWTID(), keepUntil) != null) return invalid("replayed jti");
    Object sid = claims.getClaim("sid");
    int ended =
        sid instanceof String s && !s.isEmpty()
            ? sessions.deleteBySid(s)
            : sessions.deleteBySub(claims.getSubject());
    log.info("BFF back-channel logout ended {} session(s)", ended);
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).build();
  }

  private String endSessionUrl(BffSession session) {
    try {
      var endSession = oidc.discovery().endSession();
      if (endSession == null) return properties.postLogoutRedirectUri();
      StringBuilder url =
          new StringBuilder(endSession.toString())
              .append(endSession.getRawQuery() == null ? '?' : '&')
              .append("client_id=")
              .append(BffOidcClient.enc(properties.getClientId()))
              .append("&post_logout_redirect_uri=")
              .append(BffOidcClient.enc(properties.postLogoutRedirectUri()));
      if (session.tokens().idToken() != null)
        url.append("&id_token_hint=").append(BffOidcClient.enc(session.tokens().idToken()));
      return url.toString();
    } catch (BffOidcClient.OidcException ex) {
      return properties.postLogoutRedirectUri();
    }
  }

  private static ResponseEntity<Map<String, String>> invalid(String reason) {
    log.warn("BFF back-channel logout rejected: {}", reason);
    return ResponseEntity.badRequest()
        .cacheControl(CacheControl.noStore())
        .body(Map.of("error", "invalid_request"));
  }

  @Scheduled(fixedDelay = 60_000)
  void purgeSeen() {
    Instant now = Instant.now();
    seenJti.values().removeIf(until -> until.isBefore(now));
  }
}
