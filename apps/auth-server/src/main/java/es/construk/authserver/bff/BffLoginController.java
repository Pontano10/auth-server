package es.construk.authserver.bff;

import com.nimbusds.jwt.JWTClaimsSet;
import es.construk.authserver.ops.AuthMetrics;
import es.construk.authserver.web.RateLimitStore;
import es.construk.authserver.web.SharedStateKeyHasher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** `/login` and `/callback` of the portal-admin BFF: Code + PKCE as a confidential RP. */
@Slf4j
@RestController
@RequestMapping(BffPortalAdminProperties.PATH)
public class BffLoginController {
  static final String SCOPE = "openid profile email offline_access";
  private static final int STARTS_PER_MINUTE = 20;

  private final BffPortalAdminProperties properties;
  private final BffOidcClient oidc;
  private final BffLoginTransactions transactions;
  private final BffSessionStore sessions;
  private final RateLimitStore rateLimits;
  private final SharedStateKeyHasher sourceHasher;

  public BffLoginController(
      BffPortalAdminProperties properties,
      BffOidcClient oidc,
      BffLoginTransactions transactions,
      BffSessionStore sessions,
      RateLimitStore rateLimits,
      SharedStateKeyHasher sourceHasher) {
    this.properties = properties;
    this.oidc = oidc;
    this.transactions = transactions;
    this.sessions = sessions;
    this.rateLimits = rateLimits;
    this.sourceHasher = sourceHasher;
  }

  @GetMapping("/login")
  public ResponseEntity<Void> login(
      @RequestParam(required = false) String returnTo,
      @RequestParam(required = false) String prompt,
      @RequestParam(name = "max_age", required = false) String maxAge,
      @RequestParam(name = "acr_values", required = false) String acrValues,
      HttpServletRequest request,
      HttpServletResponse response) {
    if (!properties.isEnabled()) return ResponseEntity.notFound().build();
    String target = returnTo == null ? portalHome() : returnTo;
    if (!safeReturnTo(target)
        || (prompt != null && !"login".equals(prompt))
        || (maxAge != null && !"0".equals(maxAge))
        // P2.18: one class this server knows, forwarded as is; the OP decides and asserts `acr`.
        || (acrValues != null && !es.construk.authserver.service.AcrLevels.SUPPORTED.contains(acrValues))) {
      return ResponseEntity.badRequest().build();
    }
    String remoteAddress = es.construk.authserver.web.ClientAddressKey.of(request.getRemoteAddr());
    if (!rateLimits.allow(
        sourceHasher.rateLimitKey("bff-login-start:" + remoteAddress),
        STARTS_PER_MINUTE,
        Duration.ofMinutes(1))) {
      AuthMetrics.rateLimited(BffPortalAdminProperties.PATH + "/login");
      return unavailable(HttpStatus.TOO_MANY_REQUESTS, "60");
    }
    BffOidcClient.Discovery discovery;
    try {
      discovery = oidc.discovery();
    } catch (BffOidcClient.OidcException ex) {
      log.warn("BFF login unavailable ({})", ex.getClass().getSimpleName());
      return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }
    String state = InMemoryBffSessionStore.newId();
    String nonce = InMemoryBffSessionStore.newId();
    String verifier = InMemoryBffSessionStore.newId();
    boolean stepUp = prompt != null || maxAge != null;
    String txId;
    try {
      txId = transactions.start(
            sourceHasher.bffLoginSource(remoteAddress),
            new BffLoginTransactions.Transaction(
                state, nonce, verifier, target, stepUp, transactions.now(), acrValues));
    } catch (BffLoginTransactions.CapacityExceededException ex) {
      AuthMetrics.rateLimited(BffPortalAdminProperties.PATH + "/login");
      return unavailable(
          ex.sourceLimit() ? HttpStatus.TOO_MANY_REQUESTS : HttpStatus.SERVICE_UNAVAILABLE,
          ex.sourceLimit() ? "60" : "1");
    }
    BffCookies.writeTransaction(response, txId);
    StringBuilder authorize =
        new StringBuilder(discovery.authorization().toString())
            .append(discovery.authorization().getRawQuery() == null ? '?' : '&')
            .append("response_type=code&client_id=")
            .append(BffOidcClient.enc(properties.getClientId()))
            .append("&redirect_uri=")
            .append(BffOidcClient.enc(properties.redirectUri()))
            .append("&scope=")
            .append(BffOidcClient.enc(SCOPE))
            .append("&state=")
            .append(state)
            .append("&nonce=")
            .append(nonce)
            .append("&code_challenge=")
            .append(challenge(verifier))
            .append("&code_challenge_method=S256");
    if (prompt != null) authorize.append("&prompt=login");
    if (maxAge != null) authorize.append("&max_age=0");
    if (acrValues != null) authorize.append("&acr_values=").append(BffOidcClient.enc(acrValues));
    return redirect(authorize.toString());
  }

  @GetMapping("/callback")
  public ResponseEntity<Void> callback(
      @RequestParam(required = false) String code,
      @RequestParam(required = false) String state,
      @RequestParam(required = false) String iss,
      @RequestParam(required = false) String error,
      HttpServletRequest request,
      HttpServletResponse response) {
    if (!properties.isEnabled()) return ResponseEntity.notFound().build();
    BffCookies.clearTransaction(response);
    var transaction =
        BffCookies.read(request, BffCookies.TRANSACTION).flatMap(transactions::consume);
    if (transaction.isEmpty()) return failed();
    var tx = transaction.get();
    if (error != null) return failed();
    if (state == null || !MessageDigest.isEqual(bytes(state), bytes(tx.state())))
      return failed();
    if (iss != null && !properties.getIssuer().equals(iss)) return failed();
    if (code == null || code.isBlank()) return failed();
    try {
      BffOidcClient.TokenSet tokens = oidc.exchangeCode(code, tx.codeVerifier());
      if (tokens.idToken() == null) return failed();
      JWTClaimsSet claims = oidc.validateIdToken(tokens.idToken(), tx.nonce());
      Instant authTime =
          claims.getDateClaim("auth_time") == null
              ? null
              : claims.getDateClaim("auth_time").toInstant();
      if (tx.stepUp()
          && (authTime == null
              || authTime.getEpochSecond() < tx.startedAt().getEpochSecond()))
        return failed();
      // P2.21: the class asked for must come back; `acr_values` is only a request to the OP.
      if (!acrSatisfied(tx.acrValues(), claims.getStringClaim("acr"))) return failed();
      // A previous session, injected or not, is never promoted: it ends and a new id is issued.
      BffCookies.read(request, BffCookies.SESSION)
          .ifPresent(
              previous -> {
                sessions
                    .find(previous)
                    .ifPresent(s -> oidc.revokeRefreshToken(s.tokens().refreshToken()));
                sessions.delete(previous);
              });
      Map<String, Object> profile = oidc.userInfo(tokens.accessToken(), claims.getSubject());
      Instant now = transactions.now();
      String rawId =
          sessions.create(
              new BffSession(
                  claims.getSubject(),
                  claims.getStringClaim("sid"),
                  displayClaim(profile, claims, "preferred_username"),
                  displayClaim(profile, claims, "name"),
                  stringList(claims.getClaim("amr")),
                  authTime,
                  new BffSession.Tokens(
                      tokens.accessToken(),
                      now.plusSeconds(tokens.expiresIn()),
                      tokens.refreshToken(),
                      tokens.idToken()),
                  InMemoryBffSessionStore.newId(),
                  now,
                  now,
                  // DA-33: the shorter of the client's session profile and the environment cap.
                  now.plusSeconds(tokens.refreshExpiresIn() == null
                      ? properties.getAbsoluteTimeoutSeconds()
                      : Math.min(tokens.refreshExpiresIn(), properties.getAbsoluteTimeoutSeconds())),
                  tokens.refreshIdleTimeout() == null
                      ? null
                      : Math.min(tokens.refreshIdleTimeout(), properties.getIdleTimeoutSeconds())));
      BffCookies.writeSession(response, rawId);
      return redirect(properties.getOrigin() + tx.returnTo());
    } catch (BffOidcClient.OidcException | java.text.ParseException ex) {
      return failed();
    }
  }

  /** True without a request, or when the asserted class is a known one at least as strong. */
  static boolean acrSatisfied(String requested, String asserted) {
    int wanted = es.construk.authserver.service.AcrLevels.requested(requested);
    if (wanted == 0) return true;
    if (asserted == null) return false;
    int got = es.construk.authserver.service.AcrLevels.SUPPORTED.indexOf(asserted) + 1;
    return got >= wanted;
  }

  /** UserInfo first, then the ID token; only non-blank strings of bounded length. */
  static String displayClaim(Map<String, Object> profile, JWTClaimsSet claims, String name)
      throws java.text.ParseException {
    Object value = profile.get(name);
    String text = value instanceof String s ? s : claims.getStringClaim(name);
    return text == null || text.isBlank() || text.length() > 256 ? null : text;
  }

  /** Relative path under the portal, without traversal, scheme, authority or odd characters. */
  boolean safeReturnTo(String value) {
    if (value == null || value.length() > 512) return false;
    if (!value.matches("[A-Za-z0-9/._~!$&'()*+,;=:@%?-]*")) return false;
    // No traversal and no encoded '/', '.', '\\' (%2x, %5x) that a later decoder could reinterpret.
    if (value.contains("//") || value.contains("..") || value.contains("%2") || value.contains("%5"))
      return false;
    URI uri;
    try {
      uri = URI.create(value);
    } catch (IllegalArgumentException ex) {
      return false;
    }
    if (uri.getScheme() != null || uri.getRawAuthority() != null) return false;
    String home = portalHome();
    String path = uri.getRawPath();
    return path != null
        && (path.equals(home.substring(0, home.length() - 1)) || path.startsWith(home));
  }

  private String portalHome() {
    return URI.create(properties.getIssuer()).getRawPath() + "/portal-admin/";
  }

  private ResponseEntity<Void> failed() {
    log.warn("BFF login rejected");
    return redirect(properties.postLogoutRedirectUri() + "?error=login_failed");
  }

  private static ResponseEntity<Void> unavailable(HttpStatus status, String retryAfter) {
    return ResponseEntity.status(status)
        .header(HttpHeaders.RETRY_AFTER, retryAfter)
        .cacheControl(CacheControl.noStore())
        .build();
  }

  private static ResponseEntity<Void> redirect(String location) {
    return ResponseEntity.status(HttpStatus.FOUND)
        .header(HttpHeaders.LOCATION, location)
        .cacheControl(CacheControl.noStore())
        .build();
  }

  static String challenge(String verifier) {
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static byte[] bytes(String value) {
    return value.getBytes(StandardCharsets.UTF_8);
  }

  private static List<String> stringList(Object value) {
    if (!(value instanceof List<?> list)) return List.of();
    return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
  }
}
