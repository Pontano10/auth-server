package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class PolicyHttpTest {
  @Test
  void policyRedirectCannotChangeTheTrustedPolicySource() throws Exception {
    lombok.val redirectedRequests = new java.util.concurrent.atomic.AtomicInteger();
    lombok.val server =
        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/audiences/api/endpoint-policies",
        exchange -> {
          exchange.getResponseHeaders().set("Location", "/untrusted-policy");
          exchange.sendResponseHeaders(302, -1);
          exchange.close();
        });
    server.createContext(
        "/untrusted-policy",
        exchange -> {
          redirectedRequests.incrementAndGet();
          byte[] body =
              "[{\"pathPattern\":\"/**\",\"httpMethod\":\"GET\",\"authorities\":[\"ROLE_admin\"]}]"
                  .getBytes(StandardCharsets.UTF_8);
          exchange.getResponseHeaders().set("Content-Type", "application/json");
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.start();
    try {
      lombok.val props = new AuthProperties();
      props.setIssuer("http://127.0.0.1:" + server.getAddress().getPort());
      props.setAudience("api");
      props.setClientId("client");
      props.setClientSecret("secret");
      lombok.val rules =
          new EndpointPolicyClient(new AuthRsConfiguration().authRestTemplate(props), props)
              .fetchRules();
      assertTrue(rules.get(0).authorities().isEmpty());
      assertEquals(0, redirectedRequests.get());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void actualJsonCanBeDeserializedAndCredentialsPreserveSpaces() {
    lombok.val props = new AuthProperties();
    props.setIssuer("https://auth.test/auth-server");
    props.setAudience("api");
    props.setClientId("client");
    props.setClientSecret(" secret ");
    RestTemplate rest = new AuthRsConfiguration().authRestTemplate(props);
    lombok.val server = MockRestServiceServer.bindTo(rest).build();
    String basic =
        "Basic "
            + Base64.getEncoder()
                .encodeToString("client: secret ".getBytes(StandardCharsets.ISO_8859_1));
    server
        .expect(requestTo(props.buildPolicyUrl()))
        .andExpect(header("Authorization", basic))
        .andRespond(
            withSuccess(
                "[{\"pathPattern\":\"/api/**\",\"httpMethod\":\"GET\",\"authorities\":[\"ROLE_A\"]}]",
                MediaType.APPLICATION_JSON));
    lombok.val rules = new EndpointPolicyClient(rest, props).fetchRules();
    assertEquals("/api/**", rules.get(0).pathPattern());
    assertEquals("ROLE_A", rules.get(0).authorities().get(0));
    assertThrows(UnsupportedOperationException.class, () -> rules.get(0).authorities().clear());
    server.verify();
  }

  @Test
  void audienceCannotInjectQueryOrPathSegments() {
    lombok.val props = new AuthProperties();
    props.setIssuer("https://auth.test/auth-server");
    props.setAudience("api/a?grant=admin");
    assertEquals(
        "https://auth.test/auth-server/audiences/api%2Fa%3Fgrant%3Dadmin/endpoint-policies",
        props.buildPolicyUrl());
    props.setIssuer("http:/invalid");
    assertThrows(IllegalStateException.class, props::buildPolicyUrl);
  }
}
