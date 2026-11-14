package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.bff.*;
import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.net.http.HttpRequest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** BFF-02 step 4: bounded proxy, CSRF and origin checks, single-flight refresh. */
@TestPropertySource(
    properties = {
      "bff.portal-admin.issuer=https://auth.test/auth-server",
      "bff.portal-admin.client-secret=bff-test-only-secret-with-32-characters",
      "bff.portal-admin.origin=https://auth.test",
      "bff.portal-admin.backchannel-origin=http://gateway:8080"
    })
class BffApiProxyTest extends SecurityFlowTestSupport {
  static final String ISSUER = "https://auth.test/auth-server";
  static final String DISCOVERY =
      """
      {"issuer":"%1$s","authorization_endpoint":"%1$s/authorize","token_endpoint":"%1$s/token",
       "jwks_uri":"%1$s/jwks","revocation_endpoint":"%1$s/revoke",
       "end_session_endpoint":"%1$s/logout","userinfo_endpoint":"%1$s/userinfo"}"""
          .formatted(ISSUER);

  @MockitoBean BffHttp http;
  @Autowired BffSessionStore store;

  @BeforeEach
  void op() throws Exception {
    when(http.get(URI.create("http://gateway:8080/auth-server/.well-known/openid-configuration")))
        .thenReturn(new BffHttp.Response(200, DISCOVERY, Map.of()));
  }

  String session(Instant accessExpires) {
    Instant now = Instant.now();
    return store.create(
        new BffSession("user-1", "sid-1", "alice", "Alice", List.of("pwd"), now,
            new BffSession.Tokens("at-1", accessExpires, "rt-1", "id-1"),
            "csrf-1", now, now, now.plusSeconds(3600)));
  }

  static BffHttp.Response ok(String body) {
    return new BffHttp.Response(200, body,
        Map.of("Content-Type", List.of("application/json"), "Set-Cookie", List.of("x=y")));
  }

  List<HttpRequest> sent() throws Exception {
    var captor = ArgumentCaptor.forClass(HttpRequest.Builder.class);
    verify(http, atLeastOnce()).send(captor.capture());
    return captor.getAllValues().stream().map(HttpRequest.Builder::build).toList();
  }

  @Test
  void getsAreForwardedToTheFixedAdminApiWithTheBearer() throws Exception {
    when(http.send(any())).thenReturn(ok("{\"apps\":[]}"));
    String id = session(Instant.now().plusSeconds(300));
    mvc.perform(
            get("/bff/portal-admin/api/apps?page=1&size=20")
                .cookie(new Cookie(BffCookies.SESSION, id), new Cookie("JSESSIONID", "op"))
                .header("Authorization", "Bearer injected")
                .header("X-Forwarded-Host", "evil.test")
                .header("Accept", "application/json"))
        .andExpect(status().isOk())
        .andExpect(content().string("{\"apps\":[]}"))
        .andExpect(header().string("Cache-Control", "no-store"))
        .andExpect(header().doesNotExist("Set-Cookie"));
    HttpRequest request = sent().get(0);
    assertEquals(URI.create("http://gateway:8080/auth-server/admin/apps?page=1&size=20"), request.uri());
    assertEquals(List.of("Bearer at-1"), request.headers().allValues("Authorization"));
    assertTrue(request.headers().firstValue("Cookie").isEmpty());
    assertTrue(request.headers().firstValue("X-Forwarded-Host").isEmpty());
    assertEquals("application/json", request.headers().firstValue("Accept").orElseThrow());
  }

  @Test
  void coordinateCardIssuanceGetsAnExtendedButBoundedUpstreamTimeout() throws Exception {
    var coordinateCardTimeout = java.time.Duration.ofSeconds(60);
    when(http.send(any(HttpRequest.Builder.class), eq(coordinateCardTimeout)))
        .thenReturn(ok("{\"version\":1}"));
    String id = session(Instant.now().plusSeconds(300));

    mvc.perform(
            post("/bff/portal-admin/api/superadmin/users/user-1/coordinate-card")
                .cookie(new Cookie(BffCookies.SESSION, id))
                .header("X-CSRF-Token", "csrf-1")
                .header("Origin", "https://auth.test")
                .contentType("application/json")
                .content("{}"))
        .andExpect(status().isOk())
        .andExpect(content().string("{\"version\":1}"));

    var request = ArgumentCaptor.forClass(HttpRequest.Builder.class);
    verify(http).send(request.capture(), eq(coordinateCardTimeout));
    assertEquals(
        URI.create("http://gateway:8080/auth-server/admin/superadmin/users/user-1/coordinate-card"),
        request.getValue().build().uri());
  }

  @Test
  void withoutASessionOrWithABadRouteNothingIsForwarded() throws Exception {
    mvc.perform(get("/bff/portal-admin/api/apps")).andExpect(status().isUnauthorized());
    String id = session(Instant.now().plusSeconds(300));
    for (String path : List.of("/bff/portal-admin/api/a%40b", "/bff/portal-admin/api/a;b")) {
      mvc.perform(get(path).cookie(new Cookie(BffCookies.SESSION, id)))
          .andExpect(status().is4xxClientError());
    }
    verify(http, never()).send(any());
    assertFalse(BffApiProxyControllerAccess.safeRoute(".."));
    assertFalse(BffApiProxyControllerAccess.safeRoute("apps/./x"));
    assertFalse(BffApiProxyControllerAccess.safeRoute("apps//x"));
    assertFalse(BffApiProxyControllerAccess.safeRoute(""));
    assertTrue(BffApiProxyControllerAccess.safeRoute("apps/12/roles"));
  }

  @Test
  void queryRejectsMalformedPercentEscapesAndPreservesValidEncoding() throws Exception {
    String id = session(Instant.now().plusSeconds(300));
    Cookie cookie = new Cookie(BffCookies.SESSION, id);
    for (String query : List.of("q=%", "q=%2", "q=%GG", "q=%2x", "q=" + "a".repeat(2047))) {
      mvc.perform(get("/bff/portal-admin/api/apps").cookie(cookie)
              .with(request -> { request.setQueryString(query); return request; }))
          .andExpect(status().isBadRequest());
    }
    verify(http, never()).send(any());

    when(http.send(any())).thenReturn(ok("{}"));
    String query = "q=a%2Fb%20c%25&filter=x+y";
    mvc.perform(get("/bff/portal-admin/api/apps").cookie(cookie)
            .with(request -> { request.setQueryString(query); return request; }))
        .andExpect(status().isOk());
    assertEquals(query, sent().get(0).uri().getRawQuery());
  }

  @Test
  void writesNeedTheCsrfTokenAndTheSameOrigin() throws Exception {
    when(http.send(any())).thenReturn(ok("{}"));
    String id = session(Instant.now().plusSeconds(300));
    Cookie cookie = new Cookie(BffCookies.SESSION, id);
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie).header("Origin", "https://auth.test"))
        .andExpect(status().isForbidden());
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie)
            .header("X-CSRF-Token", "wrong").header("Origin", "https://auth.test"))
        .andExpect(status().isForbidden());
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Origin", "https://evil.test"))
        .andExpect(status().isForbidden());
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie).header("X-CSRF-Token", "csrf-1"))
        .andExpect(status().isForbidden());
    verify(http, never()).send(any());
    mvc.perform(delete("/bff/portal-admin/api/apps/7").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Sec-Fetch-Site", "same-origin"))
        .andExpect(status().isOk());
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Origin", "https://auth.test")
            .contentType("application/json").content("{\"name\":\"x\"}"))
        .andExpect(status().isOk());
    var requests = sent();
    assertEquals("DELETE", requests.get(0).method());
    assertEquals("POST", requests.get(1).method());
    assertEquals(12, requests.get(1).bodyPublisher().orElseThrow().contentLength());
    mvc.perform(post("/bff/portal-admin/api/apps").cookie(cookie)
            .header("X-CSRF-Token", "csrf-1").header("Origin", "https://auth.test")
            .content(new byte[BffApiProxyControllerAccess.MAX_BODY + 1]))
        .andExpect(status().isPayloadTooLarge());
  }

  @Test
  void anExpiringTokenIsRefreshedOnceForConcurrentRequests() throws Exception {
    when(http.send(any())).thenReturn(ok("{}"));
    CountDownLatch inRefresh = new CountDownLatch(1);
    when(http.postForm(eq(URI.create("http://gateway:8080/auth-server/token")), anyString(), anyString()))
        .thenAnswer(
            inv -> {
              inRefresh.countDown();
              Thread.sleep(200);
              return new BffHttp.Response(200,
                  "{\"token_type\":\"Bearer\",\"access_token\":\"at-2\",\"expires_in\":300,\"refresh_token\":\"rt-2\"}",
                  Map.of());
            });
    String id = session(Instant.now().plusSeconds(5));
    ExecutorService pool = Executors.newFixedThreadPool(4);
    List<Future<Integer>> results = new ArrayList<>();
    for (int i = 0; i < 4; i++)
      results.add(pool.submit(() -> mvc.perform(get("/bff/portal-admin/api/apps")
          .cookie(new Cookie(BffCookies.SESSION, id))).andReturn().getResponse().getStatus()));
    for (var r : results) assertEquals(200, r.get(120, TimeUnit.SECONDS));
    pool.shutdown();
    verify(http, times(1)).postForm(any(), anyString(), contains("refresh_token=rt-1"));
    var stored = store.find(id).orElseThrow();
    assertEquals("at-2", stored.tokens().accessToken());
    assertEquals("rt-2", stored.tokens().refreshToken());
    assertTrue(sent().stream().allMatch(r -> r.headers().firstValue("Authorization").orElseThrow().equals("Bearer at-2")));
  }

  @Test
  void aRefreshThatFinishesAfterLogoutDoesNotRestoreTheSession() throws Exception {
    String id = session(Instant.now().minusSeconds(1));
    when(http.postForm(eq(URI.create("http://gateway:8080/auth-server/token")), anyString(), anyString()))
        .thenAnswer(
            inv -> {
              store.delete(id); // logout lands while the refresh is in flight
              return new BffHttp.Response(200,
                  "{\"token_type\":\"Bearer\",\"access_token\":\"at-2\",\"expires_in\":300,\"refresh_token\":\"rt-2\"}",
                  Map.of());
            });
    mvc.perform(get("/bff/portal-admin/api/apps").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isUnauthorized());
    assertTrue(store.find(id).isEmpty());
    verify(http, never()).send(any());
    verify(http).postForm(eq(URI.create("http://gateway:8080/auth-server/revoke")), anyString(), contains("token=rt-2"));
  }

  @Test
  void anExpiredTokenWithoutARefreshTokenEndsTheSession() throws Exception {
    Instant now = Instant.now();
    String id =
        store.create(
            new BffSession("user-1", "sid-2", "alice", "Alice", List.of("pwd"), now,
                new BffSession.Tokens("at-1", now.minusSeconds(1), null, "id-1"),
                "csrf-1", now, now, now.plusSeconds(3600)));
    mvc.perform(get("/bff/portal-admin/api/apps").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isUnauthorized());
    assertTrue(store.find(id).isEmpty());
    verify(http, never()).postForm(any(), anyString(), anyString());
  }

  @Test
  void aRejectedRefreshEndsTheSession() throws Exception {
    when(http.postForm(eq(URI.create("http://gateway:8080/auth-server/token")), anyString(), anyString()))
        .thenReturn(new BffHttp.Response(400, "{\"error\":\"invalid_grant\"}", Map.of()));
    String id = session(Instant.now().minusSeconds(1));
    mvc.perform(get("/bff/portal-admin/api/apps").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isUnauthorized())
        .andExpect(header().string("Set-Cookie", org.hamcrest.Matchers.containsString("Max-Age=0")));
    assertTrue(store.find(id).isEmpty());
  }

  @Test
  void a401FromTheApiRetriesSafeRequestsOnceAfterARefresh() throws Exception {
    when(http.send(any()))
        .thenReturn(new BffHttp.Response(401, "", Map.of()))
        .thenReturn(ok("{\"ok\":true}"));
    when(http.postForm(eq(URI.create("http://gateway:8080/auth-server/token")), anyString(), anyString()))
        .thenReturn(new BffHttp.Response(200,
            "{\"token_type\":\"Bearer\",\"access_token\":\"at-3\",\"expires_in\":300}", Map.of()));
    String id = session(Instant.now().plusSeconds(300));
    mvc.perform(get("/bff/portal-admin/api/me").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isOk());
    assertEquals("rt-1", store.find(id).orElseThrow().tokens().refreshToken());

    when(http.send(any())).thenReturn(new BffHttp.Response(401, "", Map.of()));
    mvc.perform(get("/bff/portal-admin/api/me").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isUnauthorized());
    assertTrue(store.find(id).isEmpty());
  }

  @Test
  void stepUpAndRedirectAnswersAreHandled() throws Exception {
    String id = session(Instant.now().plusSeconds(300));
    when(http.send(any()))
        .thenReturn(new BffHttp.Response(403, "{\"error\":\"reauthentication_required\"}",
            Map.of("content-type", List.of("application/json"))))
        .thenReturn(new BffHttp.Response(302, "", Map.of("Location", List.of("https://evil.test"))))
        .thenThrow(new java.io.IOException("down"));
    mvc.perform(get("/bff/portal-admin/api/keys").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isForbidden())
        .andExpect(content().string(org.hamcrest.Matchers.containsString("reauthentication_required")));
    mvc.perform(get("/bff/portal-admin/api/keys").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isBadGateway());
    mvc.perform(get("/bff/portal-admin/api/keys").cookie(new Cookie(BffCookies.SESSION, id)))
        .andExpect(status().isBadGateway());
  }
}
