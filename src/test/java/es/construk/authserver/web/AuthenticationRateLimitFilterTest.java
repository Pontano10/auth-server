package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.config.OidcProperties;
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
      for (var result : executor.invokeAll(tasks)) result.get(5, TimeUnit.SECONDS);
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
  void oneAccountHasABudgetAcrossAddresses(String path) throws Exception {
    var filter = new AuthenticationRateLimitFilter();
    for (int i = 0; i < 10; i++) assertEquals(200, post(filter, path, "198.51.100." + i, " Alice "));
    assertEquals(429, post(filter, path, "198.51.100.99", "alice"));
    assertEquals(200, post(filter, path, "198.51.100.99", "bob"));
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
  void formAndBasicClientsAndNormalizedConfiguredOriginsUseSeparateBuckets() throws Exception {
    String pepper = "test-only-auth-rate-limit-pepper-with-32-chars";
    var hasher = new SharedStateKeyHasher(pepper);
    var oidc = new OidcProperties();
    oidc.setAllowedOrigins(List.of("https://client.test", "http://local.test", "http://other.test:8080"));
    var store = new RecordingRateLimitStore();
    var filter = new AuthenticationRateLimitFilter(store, hasher, oidc);

    var form = request("/token", "192.0.2.40");
    form.addParameter("client_id", " form-client ");
    form.addHeader("Origin", "HTTPS://CLIENT.TEST:443");
    assertEquals(200, apply(filter, form));
    assertEquals(
        List.of(
            hasher.rateLimitKey("ip:192.0.2.40:/token"),
            hasher.rateLimitKey("client:form-client:/token"),
            hasher.rateLimitKey("origin:https://client.test:/token")),
        store.keys);
    assertEquals(List.of(120, 120, 120), store.limits);

    store.clear();
    var basic = request("/token", "192.0.2.41");
    String credentials = Base64.getEncoder().encodeToString("client%3Aid:secret".getBytes(StandardCharsets.UTF_8));
    basic.addHeader("Authorization", "basic " + credentials);
    basic.addHeader("Origin", "http://LOCAL.TEST:80");
    assertEquals(200, apply(filter, basic));
    assertEquals(
        List.of(
            hasher.rateLimitKey("ip:192.0.2.41:/token"),
            hasher.rateLimitKey("client:client:id:/token"),
            hasher.rateLimitKey("origin:http://local.test:/token")),
        store.keys);

    store.clear();
    var nonDefaultPort = request("/token", "192.0.2.42");
    nonDefaultPort.addHeader("Origin", "http://OTHER.TEST:8080");
    assertEquals(200, apply(filter, nonDefaultPort));
    assertEquals(2, store.keys.size());
    assertEquals(hasher.rateLimitKey("origin:http://other.test:8080:/token"), store.keys.get(1));
  }

  @Test
  void malformedClientCredentialsAndUntrustedOriginsDoNotCreateBuckets() throws Exception {
    String pepper = "test-only-auth-rate-limit-pepper-with-32-chars";
    var hasher = new SharedStateKeyHasher(pepper);
    var oidc = new OidcProperties();
    oidc.setAllowedOrigins(Arrays.asList(null, "http://[", "https://client.test"));
    var store = new RecordingRateLimitStore();
    var filter = new AuthenticationRateLimitFilter(store, hasher, oidc);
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

    oidc.setAllowedOrigins(null);
    store.clear();
    var missingAllowlist = request("/token", "192.0.2.55");
    missingAllowlist.addHeader("Origin", "https://client.test");
    assertEquals(200, apply(filter, missingAllowlist));
    assertEquals(1, store.keys.size());
  }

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
