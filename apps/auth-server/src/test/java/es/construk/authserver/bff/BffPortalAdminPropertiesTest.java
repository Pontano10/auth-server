package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class BffPortalAdminPropertiesTest {
  private static final String ISSUER = "https://id.test/auth-server";

  private static BffPortalAdminProperties enabled() {
    var p = new BffPortalAdminProperties();
    p.setIssuer(ISSUER);
    p.setClientSecret("s".repeat(32));
    p.setOrigin("https://id.test");
    return p;
  }

  @Test
  void withoutASecretTheModuleIsDisabledAndNotValidated() {
    var p = new BffPortalAdminProperties();
    assertFalse(p.isEnabled());
    p.validate(ISSUER);
    p.setClientSecret(" ");
    assertFalse(p.isEnabled());
    p.validate(ISSUER);
  }

  @Test
  void urisDeriveFromTheOriginAndTheIssuerPath() {
    var p = enabled();
    p.validate(ISSUER);
    assertTrue(p.isEnabled());
    assertEquals("https://id.test/auth-server/bff/portal-admin/callback", p.redirectUri());
    assertEquals(
        "https://id.test/auth-server/bff/portal-admin/backchannel-logout",
        p.backchannelLogoutUri());
    assertEquals("https://id.test/auth-server/portal-admin/login", p.postLogoutRedirectUri());
  }

  @Test
  void validInternalOriginsAndBoundaryTimeoutsAreAccepted() {
    for (String backchannel : new String[] {null, " ", "http://gateway:8080", "https://gateway"}) {
      var p = enabled();
      p.setBackchannelOrigin(backchannel);
      p.validate(ISSUER);
    }
    var p = enabled();
    p.setIdleTimeoutSeconds(60);
    p.setAbsoluteTimeoutSeconds(60);
    p.validate(ISSUER);
    p.setIdleTimeoutSeconds(86_400);
    p.setAbsoluteTimeoutSeconds(86_400);
    p.validate(ISSUER);
  }

  @Test
  void anEnabledButUnsafeConfigurationFailsClosed() {
    List<Consumer<BffPortalAdminProperties>> variants =
        List.of(
            p -> p.setIssuer(null),
            p -> p.setIssuer("https://other.test/auth-server"),
            p -> p.setClientId(null),
            p -> p.setClientId("bad id"),
            p -> p.setClientSecret("short"),
            p -> p.setOrigin(null),
            p -> p.setOrigin("http://id.test"),
            p -> p.setOrigin("https://id.test/path"),
            p -> p.setOrigin("https://id.test?x=1"),
            p -> p.setOrigin("https://user@id.test"),
            p -> p.setOrigin("https://id.test#fragment"),
            p -> p.setOrigin("ftp://id.test"),
            p -> p.setBackchannelOrigin("ftp://gateway:8080"),
            p -> p.setBackchannelOrigin("http:gateway"),
            p -> p.setBackchannelOrigin("http://gateway:8080#fragment"),
            p -> p.setBackchannelOrigin("http://user@gateway:8080"),
            p -> p.setBackchannelOrigin("http://gateway:8080/path"),
            p -> p.setBackchannelOrigin("http://gateway:8080?x=1"),
            p -> p.setIdleTimeoutSeconds(59),
            p -> p.setIdleTimeoutSeconds(86_401),
            p -> p.setAbsoluteTimeoutSeconds(1_799),
            p -> p.setAbsoluteTimeoutSeconds(86_401));
    for (var change : variants) {
      var p = enabled();
      change.accept(p);
      assertThrows(IllegalArgumentException.class, () -> p.validate(ISSUER));
    }
  }
}
