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
import es.construk.authserver.jpa.repository.ClientRepository;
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
  public record Outcome(Kind kind, Mode mode, String transactionId, String userId) {}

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
  private final ClientRepository clients;
  private final UserRepository users;
  private final AccountSecurityService accounts;
  private final PrivilegedAccounts privileged;
  private final SecretEnvelope envelope;
  private final FederationHttp http;
  private final AuditLogService audit;

  @Value("${oidc.issuer}")
  private String issuer;

  private record Discovery(Map<String, Object> document, Instant fetchedAt) {}

  private final Map<String, Discovery> discoveries = new ConcurrentHashMap<>();

  public static String secretContext(String slug) {
    return "auth-server/idp-secret/v1/" + slug;
  }

  /** The providers a client's application offers on its login page. */
  @Transactional(readOnly = true)
  public List<ProviderView> providersFor(String clientId) {
    var client = clientId == null ? null : clients.findById(clientId).orElse(null);
    if (client == null || client.getApp() == null) return List.of();
    String app = client.getApp().getCode();
    return providers.findByEnabledTrueOrderByName().stream()
        .filter(p -> p.getAppCodes().contains(app))
        .map(p -> new ProviderView(p.getSlug(), p.getName()))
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
      return finish(p, idp, claims.getSubject());
    } catch (IllegalArgumentException | IllegalStateException | java.text.ParseException
        | com.nimbusds.jose.JOSEException ex) {
      return failed(p, "INVALID_RESPONSE");
    }
  }

  private Outcome finish(Pending p, IdentityProvider idp, String subject) {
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
    if (existing == null) return failed(p, "NOT_LINKED");
    var user = users.findById(existing.getUserId()).orElse(null);
    if (user == null
        || !user.isEnabled()
        || privileged.isPrivileged(user.getUserId())
        || !accounts.isMfaAllowed(user.getUserId(), p.clientId()))
      return failed(p, "ACCOUNT_NOT_ELIGIBLE");
    existing.setLastLoginAt(Instant.now());
    identities.save(existing);
    return new Outcome(Kind.LOGIN, p.mode(), p.transactionId(), user.getUserId());
  }

  JWTClaimsSet validate(
      IdentityProvider idp, Map<String, Object> metadata, String idToken, String nonce)
      throws java.text.ParseException, com.nimbusds.jose.JOSEException {
    var jwt = SignedJWT.parse(idToken);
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
    var claims = jwt.getJWTClaimsSet();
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
