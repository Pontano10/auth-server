package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.controller.OAuthExceptionHandler;
import es.construk.authserver.jpa.entity.Client;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class AuthenticationRateLimitFilterTest {
  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.ValueSource(strings = {"/login", "/password/recovery/request"})
  void forgedForwardedHeadersCannotResetTheBudget(String protectedPath) throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    for (int i = 0; i < 21; i++) {
      var request = new MockHttpServletRequest("POST", "/auth-server" + protectedPath);
      request.setContextPath("/auth-server");
      request.setRemoteAddr("192.0.2.1");
      request.addHeader("X-Forwarded-For", "198.51.100." + i);
      var response = new MockHttpServletResponse();
      filter.doFilter(request, response, (req, res) -> allowed.incrementAndGet());
      if (i == 20) {
        assertEquals(429, response.getStatus());
        assertEquals("60", response.getHeader("Retry-After"));
      }
    }
    assertEquals(20, allowed.get());
  }

  @Test
  void addressesOfOneIpv6Slash64ShareTheBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    for (int i = 0; i < 21; i++) {
      // A client rotating the interface identifier inside its /64 is still one client.
      var request = new MockHttpServletRequest("POST", "/login");
      request.setRemoteAddr("2001:db8:7:8:" + Integer.toHexString(i + 1) + "::1");
      var response = new MockHttpServletResponse();
      filter.doFilter(request, response, (req, res) -> allowed.incrementAndGet());
      if (i == 20) assertEquals(429, response.getStatus());
    }
    assertEquals(20, allowed.get());
    // The next /64 is another client with its own budget.
    var other = new MockHttpServletRequest("POST", "/login");
    other.setRemoteAddr("2001:db8:7:9::1");
    var response = new MockHttpServletResponse();
    filter.doFilter(other, response, (req, res) -> allowed.incrementAndGet());
    assertEquals(21, allowed.get());
  }

  @Test
  void concurrentRequestsCannotOverspendTheLoginBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    try (var executor = Executors.newFixedThreadPool(8)) {
      var tasks = new java.util.ArrayList<Callable<Void>>();
      for (int i = 0; i < 50; i++)
        tasks.add(
            () -> {
              var request = new MockHttpServletRequest("POST", "/login");
              request.setRemoteAddr("192.0.2.2");
              filter.doFilter(
                  request, new MockHttpServletResponse(), (req, res) -> allowed.incrementAndGet());
              return null;
            });
      for (var result : executor.invokeAll(tasks)) result.get(120, TimeUnit.SECONDS);
    }
    assertEquals(20, allowed.get());
  }

  @Test
  void resetConfirmationHasItsOwnBoundedOriginBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    var allowed = new AtomicInteger();
    for (int i = 0; i < 31; i++) {
      var req = new MockHttpServletRequest("POST", "/password/recovery/confirm");
      req.setRemoteAddr("192.0.2.3");
      var res = new MockHttpServletResponse();
      filter.doFilter(req, res, (a, b) -> allowed.incrementAndGet());
      if (i == 30) {
        assertEquals(429, res.getStatus());
        assertEquals("60", res.getHeader("Retry-After"));
      }
    }
    assertEquals(30, allowed.get());
  }

  @Test
  void aFullTableNeverDeniesNewClients() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 10_000; i++) assertEquals(200, post(filter, "/login", "10.0." + i, null));
    assertEquals(200, post(filter, "/token", "192.0.2.10", null));
    assertEquals(200, post(filter, "/introspect", "192.0.2.11", null));
    assertTrue(filter.trackedKeys() <= 10_000);
  }

  @Test
  void busyClientsKeepTheirBudgetWhileIdleKeysAreEvicted() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 20; i++) assertEquals(200, post(filter, "/login", "192.0.2.20", null));
    for (int i = 0; i < 9_999; i++) post(filter, "/token", "10.1." + i, null);
    assertEquals(429, post(filter, "/login", "192.0.2.20", null));
    for (int i = 0; i < 10; i++) post(filter, "/token", "10.2." + i, null);
    assertEquals(429, post(filter, "/login", "192.0.2.20", null));
  }

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.ValueSource(strings = {"/login", "/password/recovery/request"})
  void oneAccountCannotExhaustAnotherSourcesBudget(String path) throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 10; i++) assertEquals(200, post(filter, path, "198.51.100.1", " Alice "));
    assertEquals(429, post(filter, path, "198.51.100.1", "alice"));
    assertEquals(200, post(filter, path, "198.51.100.99", "alice"));
    assertEquals(200, post(filter, path, "198.51.100.98", null));
    assertEquals(200, post(filter, path, "198.51.100.97", "x".repeat(256)));
  }

  @Test
  void accountBudgetIsNotSpentWhenTheAddressIsAlreadyLimited() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 20; i++) post(filter, "/login", "192.0.2.30", "user" + i);
    assertEquals(429, post(filter, "/login", "192.0.2.30", "carol"));
    for (int i = 0; i < 10; i++) assertEquals(200, post(filter, "/login", "192.0.2.31", "carol"));
  }

  @Test
  void callerSuppliedClientAndOriginHintsNeverSelectSharedBuckets() throws Exception {
    String pepper = "test-only-auth-rate-limit-pepper-with-32-chars";
    var hasher = new SharedStateKeyHasher(pepper);
    var store = new RecordingRateLimitStore();
    var filter = new AuthenticationRateLimitFilter(store, hasher);

    var form = request("/token", "192.0.2.40");
    form.addParameter("client_id", " form-client ");
    form.addHeader("Origin", "HTTPS://CLIENT.TEST:443");
    assertEquals(200, apply(filter, form));
    assertEquals(
        List.of(hasher.rateLimitKey("ip:192.0.2.40:/token")),
        store.keys);
    assertEquals(List.of(120), store.limits);

    store.clear();
    var basic = request("/token", "192.0.2.41");
    String credentials = Base64.getEncoder().encodeToString("client%3Aid:secret".getBytes(StandardCharsets.UTF_8));
    basic.addHeader("Authorization", "basic " + credentials);
    basic.addHeader("Origin", "http://LOCAL.TEST:80");
    assertEquals(200, apply(filter, basic));
    assertEquals(
        List.of(hasher.rateLimitKey("ip:192.0.2.41:/token")),
        store.keys);

    store.clear();
    var nonDefaultPort = request("/token", "192.0.2.42");
    nonDefaultPort.addHeader("Origin", "http://OTHER.TEST:8080");
    assertEquals(200, apply(filter, nonDefaultPort));
    assertEquals(1, store.keys.size());
    assertEquals(hasher.rateLimitKey("ip:192.0.2.42:/token"), store.keys.get(0));
  }

  @Test
  void bffLoginBudgetIsChargedAtItsDedicatedAdmissionBoundary() throws Exception {
    var store = new RecordingRateLimitStore();
    var filter =
        new AuthenticationRateLimitFilter(
            store, new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"));
    assertEquals(200, getBffLogin(filter, "192.0.2.60"));
    assertTrue(store.keys.isEmpty());
  }

  @Test
  void pushedAuthorizationRequestsHaveASourceBoundBudget() throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 60; i++) assertEquals(200, post(filter, "/par", "192.0.2.62", null));
    assertEquals(429, post(filter, "/par", "192.0.2.62", null));
  }

  @Test
  void malformedClientCredentialsAndUntrustedOriginsDoNotCreateBuckets() throws Exception {
    String pepper = "test-only-auth-rate-limit-pepper-with-32-chars";
    var hasher = new SharedStateKeyHasher(pepper);
    var store = new RecordingRateLimitStore();
    var filter = new AuthenticationRateLimitFilter(store, hasher);
    List<String> invalidAuthorization =
        Arrays.asList(
            null,
            "Bearer token",
            "x".repeat(1025),
            "Basic %%%",
            "Basic " + Base64.getEncoder().encodeToString("client".getBytes(StandardCharsets.UTF_8)),
            "Basic " + Base64.getEncoder().encodeToString(":secret".getBytes(StandardCharsets.UTF_8)));
    for (String authorization : invalidAuthorization) {
      var req = request("/token", "192.0.2.50");
      if (authorization != null) req.addHeader("Authorization", authorization);
      assertEquals(200, apply(filter, req));
      assertEquals(hasher.rateLimitKey("ip:192.0.2.50:/token"), store.keys.get(store.keys.size() - 1));
    }

    store.clear();
    var whitespaceClient = request("/token", "192.0.2.51");
    whitespaceClient.addParameter("client_id", "   ");
    assertEquals(200, apply(filter, whitespaceClient));
    assertEquals(1, store.keys.size());

    store.clear();
    var longClient = request("/token", "192.0.2.52");
    longClient.addParameter("client_id", "c".repeat(101));
    assertEquals(200, apply(filter, longClient));
    assertEquals(1, store.keys.size());

    for (String origin :
        List.of(
            "not a URI",
            "/relative",
            "http://",
            "https://user@client.test",
            "https://client.test?query=1",
            "https://client.test#fragment",
            "https://client.test/path",
            "ftp://client.test",
            "https://unlisted.test",
            "http://[")) {
      store.clear();
      var req = request("/token", "192.0.2.53");
      req.addHeader("Origin", origin);
      assertEquals(200, apply(filter, req));
      assertEquals(1, store.keys.size(), origin);
    }

    store.clear();
    var oversizedOrigin = request("/token", "192.0.2.54");
    oversizedOrigin.addHeader("Origin", "x".repeat(513));
    assertEquals(200, apply(filter, oversizedOrigin));
    assertEquals(1, store.keys.size());

    store.clear();
    var allowedOrigin = request("/token", "192.0.2.55");
    allowedOrigin.addHeader("Origin", "https://client.test");
    assertEquals(200, apply(filter, allowedOrigin));
    assertEquals(1, store.keys.size());
  }

  @Test
  void verifiedConfidentialClientsRetainEndpointBudgetsAndPublicClientsDoNot() {
    var hasher = new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars");
    var store = new RecordingRateLimitStore();
    var filter = new AuthenticationRateLimitFilter(store, hasher);
    var confidential = new Client("confidential");
    confidential.setConfidential(true);
    var publicClient = new Client("public");
    try {
      for (var endpoint :
          List.of(
              new EndpointBudget("/token", 120),
              new EndpointBudget("/revoke", 120),
              new EndpointBudget("/introspect", 600),
              new EndpointBudget("/device_authorization", 30))) {
        store.clear();
        bind(request(endpoint.path(), "192.0.2.50"));
        filter.chargeAuthenticatedClient(confidential);
        filter.chargeAuthenticatedClient(publicClient);
        assertEquals(
            List.of(hasher.rateLimitKey("client:confidential:" + endpoint.path())), store.keys);
        assertEquals(List.of(endpoint.limit()), store.limits);
      }
      store.clear();
      bind(request("/par", "192.0.2.50"));
      filter.chargeAuthenticatedClient(confidential);
      assertTrue(store.keys.isEmpty());
    } finally {
      RequestContextHolder.resetRequestAttributes();
    }
  }

  @Test
  void confidentialClientQuotaRejectsTheNextVerifiedRequestWithOAuthHttpSemantics() {
    var filter = new AuthenticationRateLimitFilter();
    var client = new Client("confidential");
    client.setConfidential(true);
    try {
      for (int i = 0; i < 120; i++) {
        bind(request("/token", "192.0.2." + i));
        filter.chargeAuthenticatedClient(client);
      }
      bind(request("/token", "198.51.100.3"));
      assertThrows(
          AuthenticationRateLimitFilter.ClientRateLimitExceededException.class,
          () -> filter.chargeAuthenticatedClient(client));
    } finally {
      RequestContextHolder.resetRequestAttributes();
    }
    var busy = new OAuthExceptionHandler(null).clientAuthenticationBusy();
    assertEquals(503, busy.getStatusCode().value());
    assertEquals("1", busy.getHeaders().getFirst("Retry-After"));
    assertEquals("temporarily_unavailable", busy.getBody().get("error"));
    var response = new OAuthExceptionHandler(null).clientRateLimited();
    assertEquals(429, response.getStatusCode().value());
    assertEquals("60", response.getHeaders().getFirst("Retry-After"));
    assertEquals("temporarily_unavailable", response.getBody().get("error"));
  }

  @Test
  void nonWebClientAuthenticationDoesNotConsumeABucket() {
    var store = new RecordingRateLimitStore();
    var filter =
        new AuthenticationRateLimitFilter(
            store, new SharedStateKeyHasher("test-only-auth-rate-limit-pepper-with-32-chars"));
    var client = new Client("confidential");
    client.setConfidential(true);
    RequestContextHolder.resetRequestAttributes();
    filter.chargeAuthenticatedClient(client);
    assertTrue(store.keys.isEmpty());
  }

  private static void bind(MockHttpServletRequest request) {
    RequestContextHolder.setRequestAttributes(
        new ServletRequestAttributes(request, new MockHttpServletResponse()));
  }

  private record EndpointBudget(String path, int limit) {}

  private static int post(
      AuthenticationRateLimitFilter filter, String path, String address, String username)
      throws Exception {
    var request = new MockHttpServletRequest("POST", path);
    request.setRemoteAddr(address);
    if (username != null) request.addParameter("username", username);
    var response = new MockHttpServletResponse();
    filter.doFilter(request, response, (req, res) -> {});
    return response.getStatus();
  }

  private static MockHttpServletRequest request(String path, String address) {
    var request = new MockHttpServletRequest("POST", "/auth-server" + path);
    request.setContextPath("/auth-server");
    request.setRemoteAddr(address);
    return request;
  }

  private static int apply(AuthenticationRateLimitFilter filter, MockHttpServletRequest request)
      throws Exception {
    var response = new MockHttpServletResponse();
    filter.doFilter(request, response, (req, res) -> {});
    return response.getStatus();
  }

  private static int getBffLogin(AuthenticationRateLimitFilter filter, String address)
      throws Exception {
    var request = new MockHttpServletRequest("GET", "/auth-server/bff/portal-admin/login");
    request.setContextPath("/auth-server");
    request.setRemoteAddr(address);
    return apply(filter, request);
  }

  private static final class RecordingRateLimitStore implements RateLimitStore {
    private final List<String> keys = new ArrayList<>();
    private final List<Integer> limits = new ArrayList<>();

    @Override
    public boolean allow(String keyDigest, int limit, java.time.Duration window) {
      keys.add(keyDigest);
      limits.add(limit);
      return true;
    }

    @Override
    public int trackedKeys() {
      return keys.size();
    }

    void clear() {
      keys.clear();
      limits.clear();
    }
  }
}
