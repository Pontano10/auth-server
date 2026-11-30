package es.construk.authserver.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.construk.authserver.jpa.entity.ExternalIdentity;
import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ExternalIdentityRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.SecretEnvelope;
import jakarta.servlet.http.HttpSession;
import java.io.Serializable;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Sign-in with an external OpenID Connect provider (P2.9): authorization code with PKCE, a state
 * and a nonce bound to the browser session, and strict validation of the ID token. Identities are
 * linked only by a person who is already signed in; nothing is linked by e-mail and no account is
 * created automatically.
 */
@Service
@RequiredArgsConstructor
public class FederationService {
  public enum Mode {
    LOGIN,
    LINK
  }

  public enum Kind {
    LOGIN,
    LINKED,
    FAILED
  }

  /** Outcome of a callback; {@code userId} is set for LOGIN and LINKED. */
  public record Outcome(
      Kind kind, Mode mode, String transactionId, String userId, boolean providerMfa) {
    public Outcome(Kind kind, Mode mode, String transactionId, String userId) {
      this(kind, mode, transactionId, userId, false);
    }
  }

  public record ProviderView(String slug, String name) {}

  record Pending(
      String slug,
      Mode mode,
      String transactionId,
      String clientId,
      String userId,
      String nonce,
      String verifier,
      Instant expiresAt)
      implements Serializable {}

  static final String ATTRIBUTE = "federation.pending";
  static final Duration LIFETIME = Duration.ofMinutes(10);
  private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);
  private static final SecureRandom RANDOM = new SecureRandom();

  private final IdentityProviderRepository providers;
  private final ExternalIdentityRepository identities;
  private final LoginMethodPolicyService loginMethods;
  private final UserRepository users;
  private final AccountSecurityService accounts;
  private final PrivilegedAccounts privileged;
  private final SecretEnvelope envelope;
  private final FederationHttp http;
  private final AuditLogService audit;
  private final PasswordEncoder encoder;
  private final AuthorizationRevocationService revocations;
  private final FederatedLogoutReplayStore logoutEvents;

  @Value("${oidc.issuer}")
  private String issuer;

  private record Discovery(Map<String, Object> document, Instant fetchedAt) {}

  private final Map<String, Discovery> discoveries = new ConcurrentHashMap<>();

  public static String secretContext(String slug) {
    return "auth-server/idp-secret/v1/" + slug;
  }

  /** The providers a client's login page offers (sign-in methods view: client > app > global). */
  @Transactional(readOnly = true)
  public List<ProviderView> providersFor(String clientId) {
    return loginMethods.offer(clientId).providers().stream()
        .map(p -> new ProviderView(p.slug(), p.name()))
        .toList();
  }

  /** Builds the provider authorization URL and remembers the ceremony in the browser session. */
  @Transactional(readOnly = true)
  public String begin(
      HttpSession session, String slug, Mode mode, String transactionId, String clientId, String userId) {
    var idp = providers.findById(slug == null ? "" : slug).orElse(null);
    if (idp == null || !idp.isEnabled()) throw new IllegalArgumentException("Unknown provider");
    if (mode == Mode.LOGIN && providersFor(clientId).stream().noneMatch(p -> p.slug().equals(slug)))
      throw new IllegalArgumentException("Provider not offered to this application");
    var metadata = discovery(idp);
    String nonce = random();
    String verifier = random();
    String state = random();
    synchronized (session) {
      var map = pending(session);
      map.put(
          state,
          new Pending(slug, mode, transactionId, clientId, userId, nonce, verifier, Instant.now().plus(LIFETIME)));
      session.setAttribute(ATTRIBUTE, new LinkedHashMap<>(map));
    }
    return metadata.get("authorization_endpoint")
        + (String.valueOf(metadata.get("authorization_endpoint")).contains("?") ? "&" : "?")
        + "response_type=code"
        + "&client_id="
        + enc(idp.getClientId())
        + "&redirect_uri="
        + enc(callbackUri())
        + "&scope="
        + enc(idp.getScopes())
        + "&state="
        + enc(state)
        + "&nonce="
        + enc(nonce)
        + "&code_challenge="
        + enc(challenge(verifier))
        + "&code_challenge_method=S256";
  }

  public String backchannelLogoutUri(String slug) {
    return issuer.replaceAll("/+$", "") + "/login/federated/" + slug + "/backchannel-logout";
  }

  public String callbackUri() {
    return issuer.replaceAll("/+$", "") + "/login/federated/callback";
  }

  /** Completes the ceremony. Every failure looks the same to the caller; detail goes to the audit. */
  @Transactional
  public Outcome complete(HttpSession session, String state, String code, String error) {
    Pending p;
    synchronized (session) {
      var map = pending(session);
      p = state == null ? null : map.remove(state);
      session.setAttribute(ATTRIBUTE, new LinkedHashMap<>(map));
    }
    if (p == null) return failed(null, null, null, "UNKNOWN_STATE");
    if (error != null || code == null || code.isBlank() || code.length() > 2048)
      return failed(p, "PROVIDER_ERROR");
    var idp = providers.findById(p.slug()).orElse(null);
    if (idp == null || !idp.isEnabled()) return failed(p, "PROVIDER_DISABLED");
    try {
      var metadata = discovery(idp);
      var token =
          http.postForm(
              URI.create(String.valueOf(metadata.get("token_endpoint"))),
              Map.of(
                  "grant_type", "authorization_code",
                  "code", code,
                  "redirect_uri", callbackUri(),
                  "code_verifier", p.verifier()),
              idp.getClientId(),
              envelope.open(idp.getClientSecretEnc(), secretContext(idp.getSlug())));
      if (!(token.get("id_token") instanceof String idToken)) return failed(p, "NO_ID_TOKEN");
      var claims = validate(idp, metadata, idToken, p.nonce());
      var outcome = finish(p, idp, claims);
      // Single sign-on later checks that each client accepts this very provider.
      if (outcome.kind() == Kind.LOGIN)
        session.setAttribute(LoginMethodPolicyService.FEDERATED_SLUG, p.slug());
      return outcome;
    } catch (IllegalArgumentException | IllegalStateException | java.text.ParseException
        | com.nimbusds.jose.JOSEException ex) {
      return failed(p, "INVALID_RESPONSE");
    }
  }

  private Outcome finish(Pending p, IdentityProvider idp, JWTClaimsSet claims) {
    String subject = claims.getSubject();
    var existing = identities.findByIdpSlugAndSubject(idp.getSlug(), subject).orElse(null);
    if (p.mode() == Mode.LINK) {
      if (p.userId() == null || users.findById(p.userId()).isEmpty())
        return failed(p, "NO_USER");
      if (existing != null && !existing.getUserId().equals(p.userId()))
        return failed(p, "ALREADY_LINKED_ELSEWHERE");
      if (existing == null) {
        var link = new ExternalIdentity();
        link.setId(UUID.randomUUID().toString());
        link.setIdpSlug(idp.getSlug());
        link.setSubject(subject);
        link.setUserId(p.userId());
        identities.save(link);
        audit.record("IDENTITY_LINKED", "USER", p.userId(), null, "idp=" + idp.getSlug());
      }
      return new Outcome(Kind.LINKED, p.mode(), p.transactionId(), p.userId());
    }
    if (existing == null) existing = adopt(idp, claims, subject);
    if (existing == null) return failed(p, "NOT_LINKED");
    var user = users.findById(existing.getUserId()).orElse(null);
    if (user == null
        || !user.isEnabled()
        || privileged.isPrivileged(user.getUserId())
        || !accounts.isMfaAllowed(user.getUserId(), p.clientId()))
      return failed(p, "ACCOUNT_NOT_ELIGIBLE");
    existing.setLastLoginAt(Instant.now());
    identities.save(existing);
    // The provider's own second factor never counts here (Cons, 27-11-2026): whatever it asked
    // for, this server asks for its own MFA when its policy says so.
    return new Outcome(Kind.LOGIN, p.mode(), p.transactionId(), user.getUserId(), false);
  }

  static boolean amrHasMfa(JWTClaimsSet claims) {
    return claims.getClaim("amr") instanceof java.util.Collection<?> amr && amr.contains("mfa");
  }

  public static final String BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";
  private static final Duration LOGOUT_TOKEN_SKEW = Duration.ofMinutes(2);

  /**
   * OpenID Connect Back-Channel Logout 1.0: the provider tells us the person signed out there. The
   * logout token is verified like an ID token (signature, issuer, audience) and must be recent,
   * carry the logout event and no nonce. It ends every local session of the linked account, but only
   * when that account has signed in through this provider before. A valid token for a subject with
   * no local session is an idempotent success, as required by the logout protocol.
   */
  @Transactional
  public boolean backchannelLogout(String slug, String logoutToken) {
    var idp = slug == null ? null : providers.findById(slug).orElse(null);
    if (idp == null || !idp.isEnabled() || logoutToken == null || logoutToken.length() > 8192)
      return rejectedLogout(slug, "PROVIDER_OR_TOKEN");
    try {
      var claims = signedClaims(idp, discovery(idp), logoutToken);
      var audiences = claims.getAudience();
      Instant now = Instant.now();
      @SuppressWarnings("unchecked")
      var events = claims.getClaim("events") instanceof Map<?, ?> map ? (Map<String, Object>) map : null;
      Object logoutEvent = events == null ? null : events.get(BACKCHANNEL_EVENT);
      String subject = claims.getSubject();
      var expiration = claims.getExpirationTime();
      var notBefore = claims.getNotBeforeTime();
      Object authorizedParty = claims.getClaim("azp");
      if (!idp.getIssuer().equals(claims.getIssuer())
          || audiences == null
          || !audiences.contains(idp.getClientId())
          || audiences.size() > 1 && !idp.getClientId().equals(authorizedParty)
          || authorizedParty != null && !idp.getClientId().equals(authorizedParty)
          || claims.getIssueTime() == null
          || claims.getIssueTime().toInstant().isBefore(now.minus(LOGOUT_TOKEN_SKEW))
          || claims.getIssueTime().toInstant().isAfter(now.plus(LOGOUT_TOKEN_SKEW))
          || expiration == null
          || expiration.toInstant().plusSeconds(60).isBefore(now)
          || notBefore != null && notBefore.toInstant().minusSeconds(60).isAfter(now)
          || claims.getJWTID() == null
          || claims.getJWTID().isBlank()
          || claims.getClaim("nonce") != null
          || events == null
          || !(logoutEvent instanceof Map<?, ?>)
          || subject == null
          || subject.isBlank()
          || subject.length() > 255) return rejectedLogout(slug, "INVALID_TOKEN");
      // A duplicate is acknowledged without invalidating sessions created since the first delivery.
      if (!logoutEvents.record(
          slug, idp.getIssuer(), idp.getClientId(), claims.getJWTID(),
          claims.getIssueTime().toInstant().plus(LOGOUT_TOKEN_SKEW))) return true;
      var link = identities.findByIdpSlugAndSubject(slug, subject).orElse(null);
      if (link == null || link.getLastLoginAt() == null) {
        audit.record("FEDERATED_LOGOUT_NOOP", "IDP", slug, null, "NO_LOCAL_SESSION");
        return true;
      }
      revocations.revokeAllSessions(link.getUserId());
      audit.record("FEDERATED_LOGOUT", "USER", link.getUserId(), null, "idp=" + slug);
      return true;
    } catch (IllegalArgumentException | IllegalStateException | java.text.ParseException
        | com.nimbusds.jose.JOSEException ex) {
      return rejectedLogout(slug, "INVALID_TOKEN");
    }
  }

  private boolean rejectedLogout(String slug, String reason) {
    audit.record("FEDERATED_LOGOUT_REJECTED", "IDP", slug, null, reason);
    return false;
  }

  /**
   * First sign-in with an identity that is not linked yet. Only a provider the administrator marked
   * as trusted for e-mail, and only a verified address, may be matched to an existing account
   * (never a privileged one) or, for allowed domains, create a new one. Otherwise nothing happens.
   */
  private ExternalIdentity adopt(IdentityProvider idp, JWTClaimsSet claims, String subject) {
    if (!idp.isTrustedEmail()) return null;
    String email;
    try {
      email = claims.getStringClaim("email");
      if (!Boolean.TRUE.equals(claims.getClaim("email_verified"))) return null;
    } catch (java.text.ParseException ex) {
      return null;
    }
    // ASCII only: lowercasing folds characters such as the Kelvin sign (U+212A) into "k", which
    // would match another person's account or an allowed domain (P1.5, IMPROPER_UNICODE).
    if (email == null
        || email.length() > 255
        || !email.chars().allMatch(c -> c > 0x20 && c < 0x7F)
        || !email.matches("[^@\\s]+@[^@\\s]+\\.[^@\\s]+")) return null;
    email = email.strip().toLowerCase(java.util.Locale.ROOT);
    var user = users.findByEmail(email).orElse(null);
    String action;
    if (user != null) {
      if (!user.isEnabled() || privileged.isPrivileged(user.getUserId())) return null;
      action = "IDENTITY_MERGED";
    } else {
      String domain = email.substring(email.indexOf('@') + 1);
      if (!List.of(idp.getAutoDomains().split(",")).contains(domain)) return null;
      user = provision(email);
      action = "IDENTITY_PROVISIONED";
    }
    var link = new ExternalIdentity();
    link.setId(UUID.randomUUID().toString());
    link.setIdpSlug(idp.getSlug());
    link.setSubject(subject);
    link.setUserId(user.getUserId());
    identities.save(link);
    audit.record(action, "USER", user.getUserId(), null, "idp=" + idp.getSlug() + " email=" + email);
    return link;
  }

  /** A new account for a trusted provider's verified address; it has no password anyone knows. */
  private User provision(String email) {
    String base = email.substring(0, email.indexOf('@')).replaceAll("[^a-z0-9._-]", "");
    if (base.isEmpty()) base = "user";
    String name = base;
    for (int i = 2; users.findByUsername(name).isPresent(); i++) name = base + i;
    var user = new User();
    user.setUsername(name);
    user.setEmail(email);
    user.setEmailVerifiedAt(Instant.now());
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEnabled(true);
    user.setPasswordHash(encoder.encode(random()));
    user.setPasswordChangedAt(Instant.now());
    return users.save(user);
  }

  /** Parses a provider-signed JWT and returns its claims once the signature has been verified. */
  private JWTClaimsSet signedClaims(
      IdentityProvider idp, Map<String, Object> metadata, String token)
      throws java.text.ParseException, com.nimbusds.jose.JOSEException {
    var jwt = SignedJWT.parse(token);
    var alg = jwt.getHeader().getAlgorithm();
    if (!JWSAlgorithm.RS256.equals(alg) && !JWSAlgorithm.ES256.equals(alg))
      throw new IllegalArgumentException("algorithm");
    var keys = JWKSet.parse(http.getJson(httpsUri(metadata.get("jwks_uri"))));
    String kid = jwt.getHeader().getKeyID();
    JWK key =
        kid != null
            ? keys.getKeyByKeyId(kid)
            : keys.getKeys().size() == 1 ? keys.getKeys().get(0) : null;
    if (key == null) throw new IllegalArgumentException("key");
    JWSVerifier verifier =
        JWSAlgorithm.RS256.equals(alg) && key instanceof RSAKey rsa
            ? new RSASSAVerifier(rsa)
            : JWSAlgorithm.ES256.equals(alg) && key instanceof ECKey ec
                ? new ECDSAVerifier(ec)
                : null;
    if (verifier == null || !jwt.verify(verifier)) throw new IllegalArgumentException("signature");
    return jwt.getJWTClaimsSet();
  }

  JWTClaimsSet validate(
      IdentityProvider idp, Map<String, Object> metadata, String idToken, String nonce)
      throws java.text.ParseException, com.nimbusds.jose.JOSEException {
    var claims = signedClaims(idp, metadata, idToken);
    var audiences = claims.getAudience();
    Instant now = Instant.now();
    if (!idp.getIssuer().equals(claims.getIssuer())
        || audiences == null
        || !audiences.contains(idp.getClientId())
        || audiences.size() > 1 && !idp.getClientId().equals(claims.getStringClaim("azp"))
        || claims.getExpirationTime() == null
        || claims.getExpirationTime().toInstant().plusSeconds(60).isBefore(now)
        || claims.getIssueTime() != null && claims.getIssueTime().toInstant().isAfter(now.plusSeconds(60))
        || !nonce.equals(claims.getStringClaim("nonce"))
        || claims.getSubject() == null
        || claims.getSubject().isBlank()
        || claims.getSubject().length() > 255) throw new IllegalArgumentException("claims");
    return claims;
  }

  /** Discovery document of the provider, cached briefly; the issuer must match exactly. */
  Map<String, Object> discovery(IdentityProvider idp) {
    var cached = discoveries.get(idp.getIssuer());
    if (cached != null && cached.fetchedAt().plus(DISCOVERY_TTL).isAfter(Instant.now()))
      return cached.document();
    String base = idp.getIssuer().replaceAll("/+$", "");
    var document = http.getJson(httpsUri(base + "/.well-known/openid-configuration"));
    if (!idp.getIssuer().equals(document.get("issuer"))) throw new IllegalArgumentException("issuer");
    for (String field : List.of("authorization_endpoint", "token_endpoint", "jwks_uri"))
      httpsUri(document.get(field));
    discoveries.put(idp.getIssuer(), new Discovery(document, Instant.now()));
    return document;
  }

  public void forget(String issuerUrl) {
    discoveries.remove(issuerUrl);
  }

  private static URI httpsUri(Object value) {
    if (!(value instanceof String text) || text.length() > 512)
      throw new IllegalArgumentException("uri");
    var uri = URI.create(text);
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getRawFragment() != null)
      throw new IllegalArgumentException("uri");
    return uri;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Pending> pending(HttpSession session) {
    var map = (Map<String, Pending>) session.getAttribute(ATTRIBUTE);
    var copy = new LinkedHashMap<String, Pending>();
    if (map != null)
      map.forEach(
          (state, value) -> {
            if (value.expiresAt().isAfter(Instant.now())) copy.put(state, value);
          });
    while (copy.size() >= 5) copy.remove(copy.keySet().iterator().next());
    return copy;
  }

  private Outcome failed(Pending p, String reason) {
    return failed(p.slug(), p.mode(), p.transactionId(), reason);
  }

  private Outcome failed(String slug, Mode mode, String transactionId, String reason) {
    audit.record("FEDERATED_LOGIN_FAILED", "IDP", slug, null, reason);
    return new Outcome(Kind.FAILED, mode, transactionId, null);
  }

  private static String random() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String challenge(String verifier) {
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    } catch (java.security.NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static String enc(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
