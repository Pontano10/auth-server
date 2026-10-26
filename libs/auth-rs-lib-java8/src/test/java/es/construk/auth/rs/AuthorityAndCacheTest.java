package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class AuthorityAndCacheTest {

  private static final String ISS = "https://auth.test/auth-server";
  private static final Instant NOW = Instant.parse("2026-10-19T12:00:00Z");

  private static AuthProperties props() {
    lombok.val p = new AuthProperties();
    p.setIssuer(ISS);
    p.setAudience("orders");
    p.setClientId("rs");
    p.setClientSecret("secret");
    p.getBearer().setMode(BearerMode.INTROSPECTION);
    return p;
  }

  private static List<String> names(List<GrantedAuthority> a) {
    return a.stream()
        .map(GrantedAuthority::getAuthority)
        .collect(java.util.stream.Collectors.toList());
  }

  private static VerifiedBearer bearer(Set<String> scopes, Map<String, Object> claims) {
    return new VerifiedBearer("u1", "web", Compat.list("orders"), scopes, NOW, claims);
  }

  // ---------- authorities ----------

  @Test
  void scopesAndApplicationRolesBecomeAuthorities() {
    lombok.val p = props();
    p.getBearer().setApplication("ORDERS");
    lombok.val b =
        bearer(
            Compat.set("read", "bad scope", "x\\\\y"),
            Compat.map(
                "roles",
                Compat.list(
                    "ROLE_ORDERS_admin",
                    "ROLE_BILLING_admin",
                    "ROLE_GLOBAL_superadmin",
                    "ROLE_ORDERS_",
                    "admin",
                    "ROLE_ORDERS_a b"),
                AuthorityResolver.AUTHORIZATION_CLAIM,
                Compat.map("roles", Compat.list("ROLE_ORDERS_viewer", "ROLE_ORDERS_admin"))));
    assertEquals(
        Compat.list("SCOPE_read", "ROLE_ORDERS_admin", "ROLE_ORDERS_viewer"),
        names(AuthorityResolver.resolve(b, p.resolveBearer())));
  }

  @Test
  void withoutApplicationGlobalRolesOfOthersAreNeverReactivated() {
    lombok.val b =
        bearer(
            Compat.set(),
            Compat.map(
                "roles",
                Compat.list("ROLE_ORDERS_admin", "ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_user")));
    assertEquals(
        Compat.list("ROLE_ORDERS_admin"),
        names(AuthorityResolver.resolve(b, props().resolveBearer())));
    assertEquals(Compat.list("ROLE_ORDERS_admin"), names(AuthorityResolver.resolve(b, null)));
  }

  @Test
  void theGlobalApplicationMayOptInToItsOwnRoles() {
    lombok.val p = props();
    p.getBearer().setApplication("GLOBAL");
    lombok.val b =
        bearer(
            Compat.set(),
            Compat.map("roles", Compat.list("ROLE_GLOBAL_admin", "ROLE_ORDERS_admin")));
    assertEquals(
        Compat.list("ROLE_GLOBAL_admin"), names(AuthorityResolver.resolve(b, p.resolveBearer())));
  }

  @Test
  void freeFormAuthoritiesClaimAndMalformedClaimsGrantNothing() {
    lombok.val b =
        bearer(
            Compat.set(),
            Compat.map(
                "authorities",
                Compat.list("ROLE_ORDERS_admin", "ADMIN"),
                "roles",
                "ROLE_ORDERS_admin_as_string",
                AuthorityResolver.AUTHORIZATION_CLAIM,
                "not-a-map"));
    assertEquals(
        Compat.list("ROLE_ORDERS_admin_as_string"),
        names(AuthorityResolver.resolve(b, props().resolveBearer())));
    lombok.val none = bearer(Compat.set(), Compat.map("roles", Compat.list(1, 2)));
    assertTrue(AuthorityResolver.resolve(none, props().resolveBearer()).isEmpty());
  }

  @Test
  void applicationAndCacheSettingsAreValidated() {
    for (String bad :
        Compat.list("ORD ERS", "ORDERS_X", new String(new char[65]).replace("\0", "x"))) {
      lombok.val p = props();
      p.getBearer().setApplication(bad);
      assertThrows(IllegalStateException.class, p::resolveBearer, bad);
    }
    lombok.val p = props();
    p.getBearer().setApplication("  ");
    assertNull(p.resolveBearer().application());
    p.getBearer().setIntrospectionCacheTtl(Duration.ofMinutes(6));
    assertThrows(IllegalStateException.class, p::resolveBearer);
    p.getBearer().setIntrospectionCacheTtl(Duration.ofSeconds(-1));
    assertThrows(IllegalStateException.class, p::resolveBearer);
    p.getBearer().setIntrospectionCacheTtl(null);
    assertEquals(Duration.ZERO, p.resolveBearer().introspectionCacheTtl());
    p.getBearer().setIntrospectionCacheMaxEntries(0);
    assertThrows(IllegalStateException.class, p::resolveBearer);
    p.getBearer().setIntrospectionCacheMaxEntries(1_000_001);
    assertThrows(IllegalStateException.class, p::resolveBearer);
    lombok.val jwt = props();
    jwt.getBearer().setMode(BearerMode.JWT);
    jwt.getBearer().setIntrospectionCacheTtl(Duration.ofSeconds(30));
    assertEquals(Duration.ZERO, jwt.resolveBearer().introspectionCacheTtl());
  }

  // ---------- introspection cache ----------

  private static String active(long exp, String roles) {
    return "{\"active\":true,\"iss\":\""
        + ISS
        + "\",\"aud\":\"orders\",\"client_id\":\"web\","
        + "\"sub\":\"u1\",\"exp\":"
        + exp
        + ",\"roles\":"
        + roles
        + "}";
  }

  private static final class MutableClock extends Clock {
    final AtomicReference<Instant> now = new AtomicReference<>(NOW);

    @Override
    public ZoneId getZone() {
      return ZoneId.of("UTC");
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.get();
    }

    void advance(Duration d) {
      now.set(now.get().plus(d));
    }
  }

  @Test
  void noCacheByDefaultEveryRequestSeesRevocation() throws Exception {
    lombok.val p = props();
    RestTemplate rest = new AuthRsConfiguration().authRestTemplate(p);
    lombok.val server = MockRestServiceServer.bindTo(rest).build();
    server
        .expect(requestTo(ISS + "/introspect"))
        .andRespond(
            withSuccess(
                active(NOW.plusSeconds(300).getEpochSecond(), "[]"), MediaType.APPLICATION_JSON));
    server
        .expect(requestTo(ISS + "/introspect"))
        .andRespond(withSuccess("{\"active\":false}", MediaType.APPLICATION_JSON));
    lombok.val v =
        new IntrospectionBearerTokenValidator(
            p.resolveBearer(), rest, Clock.fixed(NOW, ZoneId.of("UTC")));
    v.validate("tok");
    assertThrows(InvalidBearerException.class, () -> v.validate("tok"));
    assertEquals(0, v.cacheSize());
    server.verify();
  }

  @Test
  void cachedResultsExpireAtTheConfiguredDelayOrTokenExpiry() throws Exception {
    lombok.val p = props();
    p.getBearer().setIntrospectionCacheTtl(Duration.ofSeconds(30));
    RestTemplate rest = new AuthRsConfiguration().authRestTemplate(p);
    lombok.val server = MockRestServiceServer.bindTo(rest).build();
    lombok.val clock = new MutableClock();
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(
            withSuccess(
                active(NOW.plusSeconds(300).getEpochSecond(), "[\"ROLE_ORDERS_admin\"]"),
                MediaType.APPLICATION_JSON));
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(withSuccess("{\"active\":false}", MediaType.APPLICATION_JSON));
    lombok.val v = new IntrospectionBearerTokenValidator(p.resolveBearer(), rest, clock);
    lombok.val first = v.validate("tok");
    clock.advance(Duration.ofSeconds(29));
    assertSame(first, v.validate("tok"));
    assertEquals(1, v.cacheSize());
    clock.advance(Duration.ofSeconds(1));
    // After the configured delay the revocation (or a role change) is visible.
    assertThrows(InvalidBearerException.class, () -> v.validate("tok"));
    assertEquals(0, v.cacheSize());
    server.verify();
  }

  @Test
  void cacheNeverOutlivesTheTokenAndIsBounded() throws Exception {
    lombok.val p = props();
    p.getBearer().setIntrospectionCacheTtl(Duration.ofMinutes(5));
    p.getBearer().setIntrospectionCacheMaxEntries(1);
    RestTemplate rest = new AuthRsConfiguration().authRestTemplate(p);
    lombok.val server = MockRestServiceServer.bindTo(rest).build();
    lombok.val clock = new MutableClock();
    long shortExp = NOW.plusSeconds(10).getEpochSecond();
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(withSuccess(active(shortExp, "[]"), MediaType.APPLICATION_JSON));
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(
            withSuccess(
                active(NOW.plusSeconds(300).getEpochSecond(), "[]"), MediaType.APPLICATION_JSON));
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(
            withSuccess(
                active(NOW.plusSeconds(300).getEpochSecond(), "[]"), MediaType.APPLICATION_JSON));
    server
        .expect(ExpectedCount.once(), requestTo(ISS + "/introspect"))
        .andRespond(withSuccess("{\"active\":false}", MediaType.APPLICATION_JSON));
    lombok.val v = new IntrospectionBearerTokenValidator(p.resolveBearer(), rest, clock);
    v.validate("a"); // cached until its exp (10 s), not 5 min
    v.validate("b"); // cache full with a live entry: not stored
    assertEquals(1, v.cacheSize());
    clock.advance(Duration.ofSeconds(10));
    v.validate("b"); // "a" expired: evicted, "b" stored
    assertEquals(1, v.cacheSize());
    assertThrows(InvalidBearerException.class, () -> v.validate("a"));
    server.verify();
  }

  // ---------- policy cache ----------

  @Test
  void policyCacheTtlIsBoundedAndObservable() {
    lombok.val p = props();
    assertEquals(Duration.ofMinutes(5), p.effectivePolicyCacheTtl());
    p.setPolicyCacheTtl(Duration.ZERO);
    assertEquals(Duration.ZERO, p.effectivePolicyCacheTtl());
    p.setPolicyCacheTtl(null);
    assertEquals(Duration.ZERO, p.effectivePolicyCacheTtl());
    p.setPolicyCacheTtl(Duration.ofSeconds(-5));
    assertEquals(Duration.ZERO, p.effectivePolicyCacheTtl());
    p.setPolicyCacheTtl(Duration.ofHours(2));
    assertThrows(IllegalStateException.class, p::effectivePolicyCacheTtl);
    lombok.val cfg = new AuthRsConfiguration();
    lombok.val rest = cfg.authRestTemplate(p);
    assertThrows(IllegalStateException.class, () -> cfg.endpointPolicyClient(rest, p));

    p.setPolicyCacheTtl(Duration.ofMinutes(1));
    lombok.val client = cfg.endpointPolicyClient(rest, p);
    assertEquals(Instant.EPOCH, client.snapshotTakenAt());
    MockRestServiceServer.bindTo(rest)
        .build()
        .expect(requestTo(p.buildPolicyUrl()))
        .andRespond(
            withSuccess(
                "[{\"pathPattern\":\"/a\",\"authorities\":[\"ROLE_ORDERS_admin\"]}]",
                MediaType.APPLICATION_JSON));
    client.currentRules();
    assertTrue(client.snapshotTakenAt().isAfter(Instant.EPOCH));
  }
}
