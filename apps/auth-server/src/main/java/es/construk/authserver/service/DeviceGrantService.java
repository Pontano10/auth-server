package es.construk.authserver.service;

import es.construk.authserver.Constants;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.DeviceGrant;
import es.construk.authserver.jpa.repository.DeviceGrantRepository;
import es.construk.authserver.util.OAuthScopes;
import es.construk.authserver.util.TokenDigests;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * P2.7, RFC 8628. The browser half reuses {@code /authorize} (login, MFA, consent, sessions) with a
 * server-built request whose redirect lands on {@code /device/callback}; the code and PKCE verifier
 * are then parked on the request until the device redeems them at {@code /token}.
 */
@Service
@RequiredArgsConstructor
public class DeviceGrantService {
  public static final String GRANT = "urn:ietf:params:oauth:grant-type:device_code";
  static final Duration LIFETIME = Duration.ofMinutes(10);
  static final int INTERVAL = 5;
  private static final String ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";
  private static final SecureRandom RANDOM = new SecureRandom();

  private final DeviceGrantRepository grants;
  private final AuthorizationService authorization;
  private final TokenService tokens;
  private final ClientAuthenticationService clientAuthentication;
  private final JwtService jwt;
  private final AuditLogService audit;

  /** Step 1: the device asks for codes. */
  @Transactional
  public Map<String, Object> start(Client client, String scope, String requesterIp) {
    authorization.validateGrant(client, GRANT);
    if (scope == null || !OAuthScopes.isValid(scope)) throw new OAuthJsonException("invalid_scope");
    Set<String> requested = OAuthScopes.parse(scope);
    Set<String> allowed =
        client.getAllowedScopes().stream().map(s -> s.getScope()).collect(Collectors.toSet());
    if (!requested.contains("openid") || !allowed.containsAll(requested))
      throw new OAuthJsonException("invalid_scope");

    String deviceCode = randomUrlSafe(32);
    String userCode = userCode();
    var row = new DeviceGrant();
    row.setId(UUID.randomUUID().toString());
    row.setDeviceCodeHash(TokenDigests.digest(deviceCode));
    row.setUserCodeHash(userCodeHash(userCode));
    row.setClientId(client.getClientId());
    row.setScopes(OAuthScopes.canonical(scope));
    row.setExpiresAt(Instant.now().plus(LIFETIME));
    row.setPollInterval(INTERVAL);
    row.setRequesterIp(requesterIp);
    grants.save(row);

    String verification = jwt.getIssuer() + "/device.html";
    String pretty = userCode.substring(0, 4) + "-" + userCode.substring(4);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("device_code", deviceCode);
    body.put("user_code", pretty);
    body.put("verification_uri", verification);
    body.put(
        "verification_uri_complete",
        UriComponentsBuilder.fromUriString(verification).queryParam("user_code", pretty).build().toUriString());
    body.put("expires_in", LIFETIME.toSeconds());
    body.put("interval", INTERVAL);
    return body;
  }

  /** What the person sees before approving; empty for an unknown, expired or already used code. */
  @Transactional(readOnly = true)
  public Optional<DeviceGrant> pending(String userCode) {
    if (userCode == null) return Optional.empty();
    return grants
        .findByUserCodeHash(userCodeHash(userCode))
        .filter(d -> DeviceGrant.PENDING.equals(d.getStatus()))
        .filter(d -> d.getExpiresAt().isAfter(Instant.now()));
  }

  @Transactional(readOnly = true)
  public Optional<DeviceGrant> pendingById(String id) {
    if (id == null) return Optional.empty();
    return grants
        .findById(id)
        .filter(d -> DeviceGrant.PENDING.equals(d.getStatus()))
        .filter(d -> d.getExpiresAt().isAfter(Instant.now()));
  }

  /** Step 2: the person accepted the confirmation page; build the /authorize request to follow. */
  @Transactional
  public String authorizeUrl(String id, String state) {
    var row = grants.findByIdForUpdate(id).orElseThrow(() -> new OAuthJsonException("invalid_request"));
    if (!DeviceGrant.PENDING.equals(row.getStatus()) || !row.getExpiresAt().isAfter(Instant.now()))
      throw new OAuthJsonException("expired_token");
    String verifier = randomUrlSafe(48);
    row.setCodeVerifier(verifier);
    grants.save(row);
    return UriComponentsBuilder.fromUriString(jwt.getIssuer() + Constants.AuthServer.AUTHORIZE)
        .queryParam("response_type", "code")
        .queryParam("client_id", row.getClientId())
        .queryParam("redirect_uri", callbackUri())
        .queryParam("scope", row.getScopes())
        .queryParam("state", state)
        .queryParam("code_challenge", challenge(verifier))
        .queryParam("code_challenge_method", "S256")
        .build()
        .encode()
        .toUriString();
  }

  public String callbackUri() {
    return jwt.getIssuer() + "/device/callback";
  }

  /** The /authorize flow finished: park the code until the device redeems it. */
  @Transactional
  public boolean approved(String id, String code) {
    var row = grants.findByIdForUpdate(id).orElse(null);
    if (row == null
        || !DeviceGrant.PENDING.equals(row.getStatus())
        || !row.getExpiresAt().isAfter(Instant.now())
        || !TokenDigests.isCredential(code)) return false;
    row.setAuthCode(code);
    row.setStatus(DeviceGrant.APPROVED);
    grants.save(row);
    audit.record("DEVICE_APPROVED", "CLIENT", row.getClientId(), null, null);
    return true;
  }

  @Transactional
  public void deny(String id) {
    grants
        .findByIdForUpdate(id)
        .filter(d -> DeviceGrant.PENDING.equals(d.getStatus()))
        .ifPresent(
            d -> {
              d.setStatus(DeviceGrant.DENIED);
              d.setCodeVerifier(null);
              grants.save(d);
              audit.record("DEVICE_DENIED", "CLIENT", d.getClientId(), null, null);
            });
  }

  /** Step 3: the device polls /token. Errors follow RFC 8628 section 3.5. */
  @Transactional(noRollbackFor = OAuthJsonException.class)
  public Map<String, Object> poll(
      String authorizationHeader,
      String deviceCode,
      String clientId,
      String clientSecret,
      String assertionType,
      String assertion) {
    return poll(
        authorizationHeader, deviceCode, clientId, clientSecret, assertionType, assertion,
        DpopProofService.Proofs.none());
  }

  /** Same as above with the DPoP proofs of the request (a client that requires DPoP). */
  @Transactional(noRollbackFor = OAuthJsonException.class)
  public Map<String, Object> poll(
      String authorizationHeader,
      String deviceCode,
      String clientId,
      String clientSecret,
      String assertionType,
      String assertion,
      DpopProofService.Proofs proofs) {
    Client client =
        clientAuthentication.authenticate(
            authorizationHeader, clientId, clientSecret, assertionType, assertion);
    if (!TokenDigests.isCredential(deviceCode)) throw new OAuthJsonException("invalid_grant");
    var row =
        grants
            .findByDeviceCodeHashForUpdate(TokenDigests.digest(deviceCode))
            .filter(d -> d.getClientId().equals(client.getClientId()))
            .orElseThrow(() -> new OAuthJsonException("invalid_grant"));
    Instant now = Instant.now();
    if (DeviceGrant.CONSUMED.equals(row.getStatus())) throw new OAuthJsonException("invalid_grant");
    if (!row.getExpiresAt().isAfter(now)) {
      finish(row);
      throw new OAuthJsonException("expired_token");
    }
    if (DeviceGrant.DENIED.equals(row.getStatus())) {
      finish(row);
      throw new OAuthJsonException("access_denied");
    }
    boolean tooFast =
        row.getLastPollAt() != null
            && row.getLastPollAt().plusSeconds(row.getPollInterval()).isAfter(now);
    row.setLastPollAt(now);
    if (tooFast) {
      row.setPollInterval(row.getPollInterval() + 5);
      grants.save(row);
      throw new OAuthJsonException("slow_down");
    }
    if (DeviceGrant.PENDING.equals(row.getStatus())) {
      grants.save(row);
      throw new OAuthJsonException("authorization_pending");
    }
    // A client that requires DPoP and sent no single proof keeps its authorization for the next
    // poll instead of losing it to a misleading expired_token.
    if (client.isDpopBoundAccessTokens() && (proofs == null || proofs.values().size() != 1)) {
      grants.save(row);
      throw DpopProofService.invalidProof();
    }
    String code = row.getAuthCode(), verifier = row.getCodeVerifier();
    finish(row);
    try {
      var body =
          tokens.exchangeCodeForTokens(
              authorizationHeader, code, callbackUri(), clientId, clientSecret,
              assertionType, assertion, verifier, null, proofs);
      audit.record("DEVICE_REDEEMED", "CLIENT", client.getClientId(), null, null);
      return body;
    } catch (OAuthJsonException ex) {
      if ("invalid_dpop_proof".equals(ex.getCode())) throw ex;
      // The short-lived authorization code lapsed before the device came back for it.
      throw new OAuthJsonException("expired_token");
    }
  }

  private void finish(DeviceGrant row) {
    row.setStatus(DeviceGrant.CONSUMED);
    row.setAuthCode(null);
    row.setCodeVerifier(null);
    grants.save(row);
  }

  /** Eight letters from an alphabet without vowels, so no accidental words and no 0/O or 1/I. */
  static String userCode() {
    var sb = new StringBuilder(8);
    for (int i = 0; i < 8; i++) sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
    return sb.toString();
  }

  /** Case and dash insensitive digest of what the person typed. */
  public static String userCodeHash(String typed) {
    String normal =
        typed == null ? "" : typed.replace("-", "").replace(" ", "").toUpperCase(Locale.ROOT);
    return "uc:" + sha256Url("user-code:" + normal);
  }

  private static String sha256Url(String value) {
    try {
      return Base64.getUrlEncoder()
          .withoutPadding()
          .encodeToString(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII)));
    } catch (java.security.NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  static String challenge(String verifier) {
    return sha256Url(verifier);
  }

  private static String randomUrlSafe(int bytes) {
    byte[] b = new byte[bytes];
    RANDOM.nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }
}
