package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.data.internal.AccessTokenFormat;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** El arranque se niega con una configuración OIDC insegura o ambigua, campo a campo. */
class OidcPropertiesValidationTest {

  private static OidcProperties valid() {
    var p = new OidcProperties();
    p.setIssuer("https://auth.example.test");
    return p;
  }

  private static String refusal(Consumer<OidcProperties> change) {
    var p = valid();
    change.accept(p);
    return assertThrows(IllegalArgumentException.class, p::validate).getMessage();
  }

  @Test
  void theDefaultsWithAnHttpsIssuerAreAccepted() {
    var p = valid();
    assertDoesNotThrow(p::validate);
    p.setIssuer("http://localhost:8080");
    p.setAllowedOrigins(List.of("https://portal.example.test", "http://localhost:4200"));
    p.setClientIdMetadataDocumentUrls(" https://cimd.example.test/a , https://cimd.example.test/b ");
    p.setPairwiseSubjectSecret("x".repeat(32));
    assertDoesNotThrow(p::validate);
    assertTrue(p.supportsPairwiseSubjects());
    assertEquals(2, p.clientIdMetadataDocumentUrlSet().size());
  }

  @Test
  void tokenAndSessionLifetimesStayWithinBounds() {
    assertTrue(refusal(p -> p.setJwtAccessTokenMaxLifetimeSeconds(59)).contains("jwt-access"));
    assertTrue(refusal(p -> p.setJwtAccessTokenMaxLifetimeSeconds(3_601)).contains("jwt-access"));
    assertTrue(refusal(p -> p.setOpSessionMaxLifetimeSeconds(59)).contains("op-session"));
    assertTrue(refusal(p -> p.setOpSessionMaxLifetimeSeconds(2_592_001)).contains("op-session"));
    assertTrue(refusal(p -> p.setAccessTokenFormat(null)).contains("access-token-format"));
    assertTrue(
        refusal(p -> p.setAccessTokenFormat(AccessTokenFormat.INHERIT)).contains("access-token-format"));
  }

  @Test
  void theIssuerMustBeAnExactWebAddress() {
    for (String issuer :
        new String[] {
          null, "ftp://auth.example.test", "https://auth.example.test/", "https://auth.example.test?x=1"
        }) {
      assertTrue(refusal(p -> p.setIssuer(issuer)).contains("oidc.issuer"), String.valueOf(issuer));
    }
  }

  @Test
  void theThreeAudiencesAreRequiredAndDistinct() {
    assertTrue(refusal(p -> p.setMachineAudience(null)).contains("machine-audience"));
    assertTrue(refusal(p -> p.setMachineAudience(" ")).contains("machine-audience"));
    assertTrue(refusal(p -> p.setMachineAudience(p.getAdminAudience())).contains("machine-audience"));
    assertTrue(refusal(p -> p.setAdminAudience(null)).contains("admin-audience"));
    assertTrue(refusal(p -> p.setAdminAudience(" ")).contains("admin-audience"));
    assertTrue(refusal(p -> p.setAccountAudience(null)).contains("account-audience"));
    assertTrue(refusal(p -> p.setAccountAudience("")).contains("account-audience"));
    assertTrue(
        refusal(p -> p.setAccountAudience(p.getAdminAudience())).contains("account-audience"));
    assertTrue(
        refusal(p -> p.setAccountAudience(p.getMachineAudience())).contains("account-audience"));
  }

  @Test
  void metadataUrlsPairwiseSecretAndOriginsAreChecked() {
    assertTrue(
        refusal(p -> p.setClientIdMetadataDocumentUrls("http://cimd.example.test/a"))
            .contains("client-id-metadata"));
    assertTrue(
        refusal(
                p ->
                    p.setClientIdMetadataDocumentUrls(
                        "https://cimd.example.test/a,https://cimd.example.test/a"))
            .contains("duplicates"));
    assertTrue(refusal(p -> p.setPairwiseSubjectSecret("short")).contains("pairwise"));
    assertTrue(refusal(p -> p.setAllowedOrigins(List.of("javascript:x"))).contains("origin"));
    assertTrue(
        refusal(p -> p.setAllowedOrigins(List.of("https://portal.example.test/app")))
            .contains("only scheme"));
    assertTrue(
        refusal(p -> p.setAllowedOrigins(List.of("https://portal.example.test?x=1")))
            .contains("only scheme"));
    var p = valid();
    p.setPairwiseSubjectSecret(" ");
    assertDoesNotThrow(p::validate);
    assertFalse(p.supportsPairwiseSubjects());
    p.setClientIdMetadataDocumentUrls(null);
    assertTrue(p.clientIdMetadataDocumentUrlSet().isEmpty());
  }
}
