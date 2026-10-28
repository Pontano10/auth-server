package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jwt.JWTClaimsSet;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.service.JwtService;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/** `id_token_hint` is untrusted input: every malformed or foreign shape is refused. */
class IdentityHintValidationTest extends SecurityFlowTestSupport {
  @Autowired JwtService jwt;

  String hint(Consumer<JWTClaimsSet.Builder> extra) {
    return jwt.signIdToken(
        b -> {
          b.issuer(jwt.getIssuer())
              .subject("user-1")
              .audience("client-1")
              .issueTime(new Date())
              .expirationTime(Date.from(Instant.now().plusSeconds(60)));
          extra.accept(b);
        });
  }

  void refused(String value) {
    assertThrows(OAuthJsonException.class, () -> jwt.validateAuthorizationHint(value, "client-1"));
    assertThrows(OAuthJsonException.class, () -> jwt.validateLogoutHint(value, "user-1"));
  }

  @Test
  void aWellFormedHintIsAcceptedForItsClientAndSubject() {
    String value = hint(b -> {});
    assertEquals("user-1", jwt.validateAuthorizationHint(value, "client-1").getSubject());
    assertEquals("user-1", jwt.validateLogoutHint(value, "user-1").getSubject());
    assertEquals("user-1", jwt.validateLogoutHint(value, null).getSubject());
    assertThrows(OAuthJsonException.class, () -> jwt.validateAuthorizationHint(value, "client-2"));
    assertThrows(OAuthJsonException.class, () -> jwt.validateLogoutHint(value, "someone-else"));
    assertThrows(
        OAuthJsonException.class, () -> jwt.validateLogoutHint(value, "user-1", c -> null));
  }

  @Test
  void malformedHeadersAndUnsignedShapesAreRefused() {
    refused(null);
    refused("x".repeat(16385));
    refused("not.a.jwt");
    refused(jwt.signAccessToken(b -> b.issuer(jwt.getIssuer()).subject("user-1").audience("client-1")));
    String good = hint(b -> {});
    String[] parts = good.split("\\.");
    // A header naming a key the server never published cannot be verified.
    String header =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                "{\"alg\":\"RS256\",\"kid\":\"unknown\",\"typ\":\"JWT\"}"
                    .getBytes(StandardCharsets.UTF_8));
    refused(header + "." + parts[1] + "." + parts[2]);
    String otherType =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8)
                    .replace("\"JWT\"", "\"logout+jwt\"")
                    .getBytes(StandardCharsets.UTF_8));
    refused(otherType + "." + parts[1] + "." + parts[2]);
    refused(parts[0] + "." + parts[1] + "." + (parts[2].startsWith("A") ? "B" : "A") + parts[2].substring(1));
  }

  @Test
  void claimsMustNameOneIssuerSubjectAudienceAndSaneTimes() {
    refused(hint(b -> b.issuer("https://elsewhere.test")));
    refused(hint(b -> b.subject("  ")));
    refused(hint(b -> b.audience(List.of("client-1", "client-2"))));
    refused(hint(b -> b.issueTime(Date.from(Instant.now().plusSeconds(600)))));
    refused(
        hint(
            b ->
                b.issueTime(Date.from(Instant.now().minusSeconds(100)))
                    .expirationTime(Date.from(Instant.now().minusSeconds(200)))));
    refused(
        jwt.signIdToken(
            b ->
                b.issuer(jwt.getIssuer())
                    .audience("client-1")
                    .issueTime(new Date())
                    .expirationTime(Date.from(Instant.now().plusSeconds(60)))));
    refused(
        jwt.signIdToken(
            b ->
                b.issuer(jwt.getIssuer())
                    .subject("user-1")
                    .audience("client-1")
                    .expirationTime(Date.from(Instant.now().plusSeconds(60)))));
    refused(
        jwt.signIdToken(
            b ->
                b.issuer(jwt.getIssuer())
                    .subject("user-1")
                    .audience("client-1")
                    .issueTime(new Date())));
  }

  @Test
  void expiredHintsOnlyEndRecentSessionsOfTheSameSubject() {
    String expired =
        hint(
            b ->
                b.issueTime(Date.from(Instant.now().minusSeconds(120)))
                    .expirationTime(Date.from(Instant.now().minusSeconds(60))));
    assertEquals("user-1", jwt.validateLogoutHint(expired, "user-1").getSubject());
    assertThrows(OAuthJsonException.class, () -> jwt.validateLogoutHint(expired, null));
    String old =
        hint(
            b ->
                b.issueTime(Date.from(Instant.now().minusSeconds(200000)))
                    .expirationTime(Date.from(Instant.now().minusSeconds(100000))));
    assertThrows(OAuthJsonException.class, () -> jwt.validateLogoutHint(old, "user-1"));
  }
}
