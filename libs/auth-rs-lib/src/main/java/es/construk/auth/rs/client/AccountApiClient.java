package es.construk.auth.rs.client;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * Helper for the account API of Auth Server ({@code /account/v1}, P2.27), used by the confidential
 * backend of an application to show and edit the signed-in person's profile.
 *
 * <p>{@link #exchange} turns the person's access token into one for the account API with Token
 * Exchange (RFC 8693, {@code resource=<account-audience>:<app>}); the result lives no longer than
 * the original and is not cached here. Security changes (password, e-mail, MFA, passkeys) are not
 * part of the API: {@link #actionUrl} builds the link to the Auth Server page that returns to the
 * application. Tokens bound with DPoP are not supported by this helper.
 *
 * <p>Thread-safe and stateless. Reuse one instance per application.
 */
public final class AccountApiClient {
  /** Default audience prefix of the account API. */
  public static final String DEFAULT_ACCOUNT_AUDIENCE = "auth-server-account";

  /** Security actions that open an Auth Server page with a way back to the application. */
  public static final Set<String> ACTIONS =
      Set.of("profile", "email", "password", "mfa", "passkeys", "sessions", "consents", "privacy");

  private final RestTemplate rest;
  private final String issuer;
  private final String clientId;
  private final String clientSecret;
  private final String resource;

  /** What the profile screen shows; e-mail and phone are null without their scopes. */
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

  /**
   * The new profile: it replaces the stored one (null or empty clears a field). Leave {@code phone}
   * null when the token lacks the {@code phone} scope: the stored number is kept.
   */
  public record ProfileUpdate(
      String displayName, String phone, String jobTitle, String locale, String timeZone) {}

  /** A permission the person gave to a client of this application. */
  public record Consent(String id, String clientId, List<String> scopes, Instant createdAt) {}

  public AccountApiClient(
      RestTemplate rest, String issuer, String clientId, String clientSecret, String appCode) {
    this(rest, issuer, clientId, clientSecret, appCode, DEFAULT_ACCOUNT_AUDIENCE);
  }

  public AccountApiClient(
      RestTemplate rest,
      String issuer,
      String clientId,
      String clientSecret,
      String appCode,
      String accountAudience) {
    this.rest = Objects.requireNonNull(rest, "rest");
    this.issuer = ClientSupport.checkedIssuer(issuer);
    this.clientId = ClientSupport.requireText(clientId, "clientId");
    this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
    this.resource =
        ClientSupport.requireText(accountAudience, "accountAudience")
            + ":"
            + ClientSupport.requireText(appCode, "appCode");
  }

  /**
   * Token Exchange: the person's access token for an account token. {@code scope} is usually
   * {@code "account"}, plus {@code email}/{@code phone} to read those fields.
   */
  public String exchange(String personAccessToken, String scope) {
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    headers.setAccept(List.of(MediaType.APPLICATION_JSON));
    headers.set(HttpHeaders.AUTHORIZATION, ClientSupport.basic(clientId, clientSecret));
    var form = new LinkedMultiValueMap<String, String>();
    form.add("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
    form.add("subject_token", ClientSupport.requireText(personAccessToken, "personAccessToken"));
    form.add("subject_token_type", "urn:ietf:params:oauth:token-type:access_token");
    form.add("resource", resource);
    form.add("scope", ClientSupport.requireText(scope, "scope"));
    Map<String, Object> body;
    try {
      body = rest.exchange(URI.create(issuer + "/token"), HttpMethod.POST,
          new HttpEntity<>(form, headers),
          new ParameterizedTypeReference<Map<String, Object>>() {}).getBody();
    } catch (HttpStatusCodeException ex) {
      throw AuthServerApiException.from(ex);
    }
    Object value = body == null ? null : body.get("access_token");
    if (!(value instanceof String access) || access.isBlank())
      throw new AuthServerApiException(502, "invalid_token_response", "Token response without access_token");
    return access;
  }

  public Profile profile(String accountToken) {
    return call(accountToken, HttpMethod.GET, "/profile", null, new ParameterizedTypeReference<Profile>() {});
  }

  public Profile updateProfile(String accountToken, ProfileUpdate update) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("displayName", update.displayName());
    // Omitted, not null: without the phone scope a null would still be refused by some mappers.
    if (update.phone() != null) body.put("phone", update.phone());
    body.put("jobTitle", update.jobTitle());
    body.put("locale", update.locale());
    body.put("timeZone", update.timeZone());
    return call(accountToken, HttpMethod.PUT, "/profile", body, new ParameterizedTypeReference<Profile>() {});
  }

  /** Browser sessions of the person; each entry as the API returns it. */
  public Map<String, Object> sessions(String accountToken, int page, int size) {
    return call(accountToken, HttpMethod.GET, "/sessions?page=" + page + "&size=" + size, null,
        new ParameterizedTypeReference<Map<String, Object>>() {});
  }

  public void revokeSession(String accountToken, String sessionId) {
    call(accountToken, HttpMethod.POST, "/sessions/" + segment(sessionId) + "/revoke", null,
        new ParameterizedTypeReference<Void>() {});
  }

  /** Only the permissions given to clients of this application. */
  public List<Consent> consents(String accountToken) {
    List<Consent> body = call(accountToken, HttpMethod.GET, "/consents", null,
        new ParameterizedTypeReference<List<Consent>>() {});
    return body == null ? List.of() : List.copyOf(body);
  }

  public void revokeConsent(String accountToken, String consentClientId) {
    call(accountToken, HttpMethod.DELETE, "/consents/" + segment(consentClientId), null,
        new ParameterizedTypeReference<Void>() {});
  }

  /**
   * Link to the Auth Server page of a security action ({@link #ACTIONS}), which returns to {@code
   * returnTo} afterwards. The return address must be a redirect address registered for this client.
   */
  public URI actionUrl(String action, String returnTo) {
    String name = ClientSupport.requireText(action, "action").toLowerCase(java.util.Locale.ROOT);
    if (!ACTIONS.contains(name)) throw new IllegalArgumentException("Unknown account action: " + action);
    return URI.create(UriComponentsBuilder.fromUriString(issuer + "/account/actions/" + name)
        .queryParam("client_id", URLEncoder.encode(clientId, StandardCharsets.UTF_8))
        .queryParam("return_to", URLEncoder.encode(ClientSupport.requireText(returnTo, "returnTo"), StandardCharsets.UTF_8))
        .build(true)
        .toUriString());
  }

  private static String segment(String value) {
    return UriUtils.encodePathSegment(ClientSupport.requireText(value, "path value"), StandardCharsets.UTF_8);
  }

  private <T> T call(
      String accountToken, HttpMethod method, String path, Object body, ParameterizedTypeReference<T> type) {
    HttpHeaders headers = new HttpHeaders();
    headers.setBearerAuth(ClientSupport.requireText(accountToken, "accountToken"));
    headers.setAccept(List.of(MediaType.APPLICATION_JSON));
    if (body != null) headers.setContentType(MediaType.APPLICATION_JSON);
    try {
      return rest.exchange(URI.create(issuer + "/account/v1" + path), method,
          new HttpEntity<>(body, headers), type).getBody();
    } catch (HttpStatusCodeException ex) {
      throw AuthServerApiException.from(ex);
    }
  }
}
