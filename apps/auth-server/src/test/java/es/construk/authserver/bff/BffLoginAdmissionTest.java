package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.web.RateLimitStore;
import es.construk.authserver.web.InMemoryRateLimitStore;
import es.construk.authserver.web.SharedStateKeyHasher;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class BffLoginAdmissionTest {
  private final BffOidcClient oidc = mock(BffOidcClient.class);
  private final BffLoginTransactions transactions = mock(BffLoginTransactions.class);
  private final BffSessionStore sessions = mock(BffSessionStore.class);
  private final RateLimitStore rateLimits = mock(RateLimitStore.class);
  private final SharedStateKeyHasher hasher =
      new SharedStateKeyHasher("test-only-bff-source-hasher-with-32-chars");
  private final BffPortalAdminProperties properties = new BffPortalAdminProperties();
  private BffLoginController controller;

  @BeforeEach
  void setup() throws Exception {
    properties.setIssuer("https://auth.test/auth-server");
    properties.setOrigin("https://auth.test");
    properties.setClientSecret("test-only-bff-secret-with-32-characters");
    controller = new BffLoginController(properties, oidc, transactions, sessions, rateLimits, hasher);
    when(rateLimits.allow(anyString(), eq(20), eq(Duration.ofMinutes(1)))).thenReturn(true);
    when(transactions.now()).thenReturn(Instant.parse("2026-11-12T00:00:00Z"));
    when(oidc.discovery()).thenReturn(new BffOidcClient.Discovery(
        URI.create("https://auth.test/auth-server/authorize"),
        URI.create("https://auth.test/auth-server/token"),
        URI.create("https://auth.test/auth-server/jwks"), null, null, null));
  }

  @Test
  void sourceAdmissionPrecedesDiscoveryAndAllocation() {
    when(rateLimits.allow(anyString(), eq(20), eq(Duration.ofMinutes(1)))).thenReturn(false);
    var response = controller.login(null, null, null, null, request(), new MockHttpServletResponse());
    assertEquals(429, response.getStatusCode().value());
    assertEquals("60", response.getHeaders().getFirst("Retry-After"));
    assertEquals("no-store", response.getHeaders().getCacheControl());
    verifyNoInteractions(oidc);
    verify(transactions, never()).start(anyString(), any());
    verify(rateLimits).allow(
        eq(hasher.rateLimitKey("bff-login-start:192.0.2.1")), eq(20), eq(Duration.ofMinutes(1)));
  }

  @Test
  void sourceAndGlobalCapacityReturnControlledResponsesWithoutCookies() {
    for (boolean sourceLimit : new boolean[] {true, false}) {
      reset(transactions);
      when(transactions.now()).thenReturn(Instant.parse("2026-11-12T00:00:00Z"));
      when(transactions.start(anyString(), any()))
          .thenThrow(new BffLoginTransactions.CapacityExceededException(sourceLimit));
      var servletResponse = new MockHttpServletResponse();
      var response = controller.login(null, null, null, null, request(), servletResponse);
      assertEquals(sourceLimit ? 429 : 503, response.getStatusCode().value());
      assertEquals(sourceLimit ? "60" : "1", response.getHeaders().getFirst("Retry-After"));
      assertEquals("no-store", response.getHeaders().getCacheControl());
      assertNull(servletResponse.getHeader("Set-Cookie"));
      verify(transactions).start(eq(hasher.bffLoginSource("192.0.2.1")), any());
    }
  }

  @Test
  void acceptedLoginKeepsRedirectAndTransactionCookie() {
    when(transactions.start(anyString(), any())).thenReturn("transaction-id");
    var servletResponse = new MockHttpServletResponse();
    var response = controller.login(null, null, null, null, request(), servletResponse);
    assertEquals(302, response.getStatusCode().value());
    assertTrue(response.getHeaders().getFirst("Location").startsWith(
        "https://auth.test/auth-server/authorize?"));
    assertTrue(servletResponse.getHeader("Set-Cookie").contains("transaction-id"));
  }

  @Test
  void sharedAddressBudgetRejectsForgedForwardedAddressesButOtherSourceCanProceed() {
    var limitedController = new BffLoginController(
        properties, oidc, transactions, sessions, new InMemoryRateLimitStore(), hasher);
    when(transactions.start(anyString(), any())).thenReturn("transaction-id");
    for (int i = 0; i < 20; i++) {
      var request = request();
      request.removeHeader("X-Forwarded-For");
      request.addHeader("X-Forwarded-For", "198.51.100." + i);
      assertEquals(302,
          limitedController.login(null, null, null, null, request, new MockHttpServletResponse())
              .getStatusCode().value());
    }
    var deniedResponse = new MockHttpServletResponse();
    assertEquals(429,
        limitedController.login(null, null, null, null, request(), deniedResponse)
            .getStatusCode().value());
    assertNull(deniedResponse.getHeader("Set-Cookie"));
    var otherSource = request();
    otherSource.setRemoteAddr("192.0.2.2");
    assertEquals(302,
        limitedController.login(null, null, null, null, otherSource, new MockHttpServletResponse())
            .getStatusCode().value());
  }

  private static MockHttpServletRequest request() {
    var request = new MockHttpServletRequest("GET", "/bff/portal-admin/login");
    request.setRemoteAddr("192.0.2.1");
    request.addHeader("X-Forwarded-For", "198.51.100.99");
    return request;
  }
}
