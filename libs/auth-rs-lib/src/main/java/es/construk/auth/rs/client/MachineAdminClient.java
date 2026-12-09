package es.construk.auth.rs.client;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Client for the machine administration API of Auth Server ({@code /provision/apps/{app}/...},
 * P2.23): people, roles, invitations and groups of one application, with a token per scope.
 *
 * <p>Gets its tokens with {@code client_credentials} ({@code client_secret_basic}) and {@code
 * resource=<machine-audience>:<app>}, and keeps each one until shortly before it expires. Each call
 * asks only for the scope that operation needs. Errors become {@link AuthServerApiException} with the
 * stable code of the API ({@code {"error":"..."}}). Tokens bound with DPoP are not supported here:
 * use a client without «Exigir DPoP» or call the API directly.
 *
 * <p>Thread-safe. Reuse one instance per application.
 */
public final class MachineAdminClient {
  /** Default audience prefix of the machine API. */
  public static final String DEFAULT_MACHINE_AUDIENCE = "auth-server-machine";

  private static final Duration EARLY_RENEWAL = Duration.ofSeconds(30);

  private final RestTemplate rest;
  private final String issuer;
  private final String clientId;
  private final String clientSecret;
  private final String appCode;
  private final String resource;
  private final Clock clock;
  private final Map<String, CachedToken> tokens = new ConcurrentHashMap<>();

  private record CachedToken(String value, Instant renewAt) {}

  /** A person of the application, as {@code GET /users/{id}} returns it. */
  public record User(
      String userId,
      String username,
      String email,
      Boolean requireMfa,
      String mfaMethod,
      List<String> roles,
      Boolean enabled,
      Boolean appBlocked) {}

  /** One page of people and the total that match. */
  public record UserPage(List<User> items, long total) {}

  /** A group the application owns or that carries its roles or attributes. */
  public record Group(
      String slug, String name, boolean enabled, boolean owned, Map<String, Object> attributes) {}

  /** A pending invitation. */
  public record Invitation(
      String id, String email, String appCode, String roleName, Instant createdAt, Instant expiresAt) {}

  /** A role of the catalog. */
  public record Role(String name, String description) {}

  /** A role that exists and was not in the synchronized list; it is never deleted on its own. */
  public record ExtraRole(String name, String description, boolean inUse) {}

  /** Result of {@link #syncRoles}. */
  /** P2.31: the exact redirect and post-logout URIs of one client of the application. */
  public record Redirects(
      String clientId, List<String> redirectUris, List<String> postLogoutRedirectUris) {}

  public record RoleSync(
      boolean dryRun,
      List<String> created,
      List<String> updated,
      List<String> unchanged,
      List<ExtraRole> extra) {}

  public MachineAdminClient(
      RestTemplate rest, String issuer, String clientId, String clientSecret, String appCode) {
    this(rest, issuer, clientId, clientSecret, appCode, DEFAULT_MACHINE_AUDIENCE, Clock.systemUTC());
  }

  public MachineAdminClient(
      RestTemplate rest,
      String issuer,
      String clientId,
      String clientSecret,
      String appCode,
      String machineAudience,
      Clock clock) {
    this.rest = Objects.requireNonNull(rest, "rest");
    this.issuer = ClientSupport.checkedIssuer(issuer);
    this.clientId = requireText(clientId, "clientId");
    this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
    this.appCode = requireText(appCode, "appCode");
    this.resource = requireText(machineAudience, "machineAudience") + ":" + this.appCode;
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  // ===== People =====

  /** {@code users.read}. {@code q} matches user name or e-mail; {@code limit} 1–500. */
  public UserPage listUsers(String q, int limit, int offset) {
    var uri = UriComponentsBuilder.fromUriString(base() + "/users")
        .queryParam("limit", limit)
        .queryParam("offset", offset);
    if (q != null && !q.isBlank()) uri.queryParam("q", q);
    ResponseEntity<List<User>> response =
        exchange("users.read", HttpMethod.GET, uri.encode().build().toUri(), null,
            new ParameterizedTypeReference<>() {});
    String total = response.getHeaders().getFirst("X-Total-Count");
    List<User> items = response.getBody() == null ? List.of() : List.copyOf(response.getBody());
    return new UserPage(items, total == null ? items.size() : Long.parseLong(total));
  }

  /** {@code users.read}. */
  public User getUser(String userId) {
    return exchange("users.read", HttpMethod.GET, uri("/users/{id}", userId), null,
        new ParameterizedTypeReference<User>() {}).getBody();
  }

  /** {@code users.block}: blocks the person in this application only. */
  public void block(String userId) {
    send("users.block", HttpMethod.POST, uri("/users/{id}/block", userId), null);
  }

  /** {@code users.block}. */
  public void unblock(String userId) {
    send("users.block", HttpMethod.POST, uri("/users/{id}/unblock", userId), null);
  }

  /** {@code users.sessions.revoke}: closes the person's sessions in this application. */
  public void revokeSessions(String userId) {
    send("users.sessions.revoke", HttpMethod.POST, uri("/users/{id}/sessions/revoke", userId), null);
  }

  /** {@code users.roles}. */
  public void addRole(String userId, String role) {
    send("users.roles", HttpMethod.PUT, uri("/users/{id}/roles/{role}", userId, role), null);
  }

  /** {@code users.roles}. */
  public void removeRole(String userId, String role) {
    send("users.roles", HttpMethod.DELETE, uri("/users/{id}/roles/{role}", userId, role), null);
  }

  /** {@code users.invite}: the person creates the account and sets the password from the e-mail. */
  public Invitation invite(String email, String role) {
    return invite(email, role, false);
  }

  /**
   * {@code users.invite} (P2.29): with {@code allowExisting} an address that already has an account
   * gets the same answer as a new one, and that person accepts the role on their own account from
   * the e-mail instead of creating another. Without it, an address in use gives {@code 409
   * email_in_use}. Use it for addresses the application knows nothing about; people already in the
   * application get roles with {@link #addRole}.
   */
  public Invitation invite(String email, String role, boolean allowExisting) {
    Map<String, Object> body = new java.util.LinkedHashMap<>();
    body.put("email", requireText(email, "email"));
    body.put("role", requireText(role, "role"));
    if (allowExisting) body.put("allowExisting", true);
    return exchange("users.invite", HttpMethod.POST, uri("/invitations"), body,
        new ParameterizedTypeReference<Invitation>() {}).getBody();
  }

  /** {@code users.invite}: pending invitations of the application. */
  public List<Invitation> listInvitations() {
    List<Invitation> body = exchange("users.invite", HttpMethod.GET, uri("/invitations"), null,
        new ParameterizedTypeReference<List<Invitation>>() {}).getBody();
    return body == null ? List.of() : List.copyOf(body);
  }

  /** {@code users.invite}: cancels a pending invitation. */
  public void revokeInvitation(String id) {
    send("users.invite", HttpMethod.DELETE, uri("/invitations/{id}", id), null);
  }

  // ===== Role catalog =====

  /** {@code roles.write}: creates missing roles and updates descriptions; never deletes. */
  public RoleSync syncRoles(List<Role> roles, boolean dryRun) {
    return exchange("roles.write", HttpMethod.POST, uri("/roles/sync"),
        Map.of("roles", List.copyOf(roles), "dryRun", dryRun),
        new ParameterizedTypeReference<RoleSync>() {}).getBody();
  }

  // ===== Groups =====

  /** {@code groups.read}: with only this application's attributes. */
  public List<Group> listGroups() {
    List<Group> body = exchange("groups.read", HttpMethod.GET, uri("/groups"), null,
        new ParameterizedTypeReference<List<Group>>() {}).getBody();
    return body == null ? List.of() : List.copyOf(body);
  }

  /** {@code groups.members}: only people already linked to the application. */
  public void addGroupMember(String slug, String userId) {
    send("groups.members", HttpMethod.PUT, uri("/groups/{slug}/members/{id}", slug, userId), null);
  }

  /** {@code groups.members}. */
  public void removeGroupMember(String slug, String userId) {
    send("groups.members", HttpMethod.DELETE, uri("/groups/{slug}/members/{id}", slug, userId), null);
  }

  // ===== Client redirects (P2.31) =====

  /** {@code clients.redirects}: redirect and post-logout URIs of a client of the application. */
  public Redirects getRedirects(String clientId) {
    return exchange("clients.redirects", HttpMethod.GET, uri("/clients/{id}/redirects", clientId), null,
        new ParameterizedTypeReference<Redirects>() {}).getBody();
  }

  /**
   * {@code clients.redirects}: adds an exact HTTPS URI; {@code logout} chooses the post-logout
   * list. Idempotent.
   */
  public Redirects addRedirect(String clientId, String redirectUri, boolean logout) {
    return exchange("clients.redirects", HttpMethod.POST, uri("/clients/{id}/redirects", clientId),
        Map.of("uri", requireText(redirectUri, "redirectUri"), "kind", logout ? "logout" : "login"),
        new ParameterizedTypeReference<Redirects>() {}).getBody();
  }

  /** {@code clients.redirects}: removes an exact URI. Idempotent; never the last login redirect. */
  public Redirects removeRedirect(String clientId, String redirectUri, boolean logout) {
    URI target =
        UriComponentsBuilder.fromUri(uri("/clients/{id}/redirects", clientId))
            .queryParam("uri", "{uri}")
            .queryParam("kind", logout ? "logout" : "login")
            .encode()
            .buildAndExpand(requireText(redirectUri, "redirectUri"))
            .toUri();
    return exchange("clients.redirects", HttpMethod.DELETE, target, null,
        new ParameterizedTypeReference<Redirects>() {}).getBody();
  }

  /** Forgets the cached tokens, e.g. after rotating the client secret. */
  public void clearTokens() {
    tokens.clear();
  }

  // ===== Plumbing =====

  private String base() {
    return issuer
        + "/provision/apps/"
        + org.springframework.web.util.UriUtils.encodePathSegment(appCode, StandardCharsets.UTF_8);
  }

  /** Each variable is one path segment: a "/" or "?" in an id can never reach another route. */
  private URI uri(String path, Object... vars) {
    Object[] segments = new Object[vars.length];
    for (int i = 0; i < vars.length; i++)
      segments[i] =
          org.springframework.web.util.UriUtils.encodePathSegment(
              requireText(String.valueOf(vars[i]), "path value"), StandardCharsets.UTF_8);
    return URI.create(UriComponentsBuilder.fromUriString(base() + path).buildAndExpand(segments).toUriString());
  }

  private void send(String scope, HttpMethod method, URI uri, Object body) {
    exchange(scope, method, uri, body, new ParameterizedTypeReference<Void>() {});
  }

  private <T> ResponseEntity<T> exchange(
      String scope, HttpMethod method, URI uri, Object body, ParameterizedTypeReference<T> type) {
    HttpHeaders headers = new HttpHeaders();
    headers.setBearerAuth(token(scope));
    headers.setAccept(List.of(MediaType.APPLICATION_JSON));
    // The API asks for a JSON content type on every write, even without a body (415 otherwise).
    if (method != HttpMethod.GET) headers.setContentType(MediaType.APPLICATION_JSON);
    try {
      return rest.exchange(uri, method, new HttpEntity<>(body, headers), type);
    } catch (HttpStatusCodeException ex) {
      // A token revoked or expired early: forget it so the next call asks for a new one.
      if (ex.getStatusCode().value() == 401) tokens.remove(scope);
      throw AuthServerApiException.from(ex);
    }
  }

  private String token(String scope) {
    Instant now = clock.instant();
    CachedToken cached = tokens.get(scope);
    if (cached != null && now.isBefore(cached.renewAt())) return cached.value();
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    headers.setAccept(List.of(MediaType.APPLICATION_JSON));
    headers.set(HttpHeaders.AUTHORIZATION, ClientSupport.basic(clientId, clientSecret));
    var form = new LinkedMultiValueMap<String, String>();
    form.add("grant_type", "client_credentials");
    form.add("scope", scope);
    form.add("resource", resource);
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
    long ttl = body.get("expires_in") instanceof Number n ? n.longValue() : 60;
    Instant renewAt = now.plusSeconds(ttl).minus(EARLY_RENEWAL);
    tokens.put(scope, new CachedToken(access, renewAt));
    return access;
  }

  private static String requireText(String value, String name) {
    return ClientSupport.requireText(value, name);
  }
}
