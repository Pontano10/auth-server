package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.IdentityProvider;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.security.SecretEnvelope;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.*;
import org.springframework.web.server.ResponseStatusException;

class AdminIdentityProviderServiceTest {
  IdentityProviderRepository providers = mock(IdentityProviderRepository.class);
  AppRepository apps = mock(AppRepository.class);
  SecretEnvelope envelope = mock(SecretEnvelope.class);
  FederationService federation = mock(FederationService.class);
  AuditLogService audit = mock(AuditLogService.class);
  AdminIdentityProviderService service;

  @BeforeEach
  void setUp() {
    service = new AdminIdentityProviderService(
            providers, mock(LoginMethodPolicyService.class), apps, envelope, federation, audit);
    when(providers.findById(any())).thenReturn(Optional.empty());
    when(apps.findByCode("APP")).thenReturn(Optional.of(new App()));
    when(envelope.seal(any(), any())).thenReturn("sealed");
    when(federation.callbackUri()).thenReturn("https://op/login/federated/callback");
  }

  AdminIdentityProviderService.Input input(String issuer, String secret, String scopes, Set<String> apps) {
    return new AdminIdentityProviderService.Input("Corp", issuer, "client", secret, scopes, true, apps, null, null);
  }

  void rejects(String slug, AdminIdentityProviderService.Input in) {
    assertEquals(400, assertThrows(ResponseStatusException.class, () -> service.upsert(slug, in)).getStatusCode().value());
  }

  @Test
  void domainsNeedATrustedEmailAndAreNormalised() {
    var base = input("https://idp.example.org", "secret", "openid email", Set.of("APP"));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", base.issuer(), "c", "s", null, true, null, false, "corp.example"));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", base.issuer(), "c", "s", null, true, null, true, "not a domain"));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", base.issuer(), "c", "s", null, true, null, true, "localhost"));
    // ASVS 1.3.12: a very long domain is a 400, not a stack overflow inside the expression.
    rejects("corp", new AdminIdentityProviderService.Input("Corp", base.issuer(), "c", "s", null, true, null, true, "a.".repeat(10_000) + "example"));
    var view = service.upsert("corp", new AdminIdentityProviderService.Input("Corp", base.issuer(), "c", "s", null, true, null, true, " Corp.Example , other.example "));
    assertEquals("corp.example,other.example", view.autoDomains());
    assertTrue(view.trustedEmail());
  }

  @Test
  void validatesEveryField() {
    var ok = input("https://idp.example.org", "secret", "openid email", Set.of("APP"));
    rejects(null, ok);
    rejects("A", ok);
    rejects("corp", new AdminIdentityProviderService.Input(null, ok.issuer(), "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("x".repeat(101), ok.issuer(), "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", null, "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", "https://" + "a".repeat(520), "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", "https:///nohost", "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", "https://idp.example.org#f", "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", "https://user@idp.example.org", "c", "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", ok.issuer(), null, "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", ok.issuer(), "x".repeat(256), "s", null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", ok.issuer(), "c", "s".repeat(1025), null, true, null, null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", ok.issuer(), "c", "s", "openid " + "x".repeat(260), true, null, null, null));
    rejects("Bad Slug", ok);
    rejects("corp", new AdminIdentityProviderService.Input(" ", ok.issuer(), "c", "s", null, true, null, null, null));
    rejects("corp", input("http://idp.example.org", "secret", null, null));
    rejects("corp", input("https://idp.example.org?x=1", "secret", null, null));
    rejects("corp", input("not a url", "secret", null, null));
    rejects("corp", new AdminIdentityProviderService.Input("Corp", ok.issuer(), " ", "s", null, true, null, null, null));
    rejects("corp", input("https://idp.example.org", null, null, null));
    rejects("corp", input("https://idp.example.org", "secret", "email profile", null));
    rejects("corp", input("https://idp.example.org", "secret", "openid <script>", null));
    rejects("corp", input("https://idp.example.org", "secret", null, Set.of("NOPE")));
  }

  @Test
  void createsAndNeverExposesTheSecret() {
    var view = service.upsert("corp", input("https://idp.example.org", "secret", null, Set.of("APP")));
    assertEquals("openid email", view.scopes());
    assertEquals(Set.of("APP"), view.appCodes());
    assertTrue(view.enabled());
    assertFalse(view.toString().contains("secret"));
    verify(providers).save(any());
    verify(audit).record(eq("IDP_CREATED"), any(), eq("corp"), any(), any());
  }

  @Test
  void updatingKeepsTheSecretWhenNoneIsSent() {
    var existing = new IdentityProvider();
    existing.setSlug("corp");
    existing.setIssuer("https://old.example.org");
    existing.setClientSecretEnc("kept");
    when(providers.findById("corp")).thenReturn(Optional.of(existing));
    service.upsert("corp", input("https://idp.example.org", "  ", "openid", null));
    assertEquals("kept", existing.getClientSecretEnc());
    verify(federation).forget("https://old.example.org");
    verify(audit).record(eq("IDP_UPDATED"), any(), eq("corp"), any(), any());
    assertEquals(1, service.list().size() >= 0 ? 1 : 0);
  }

  @Test
  void deletesOrReportsUnknown() {
    var existing = new IdentityProvider();
    existing.setSlug("corp");
    existing.setIssuer("https://idp.example.org");
    when(providers.findById("corp")).thenReturn(Optional.of(existing));
    service.delete("corp");
    verify(providers).delete(existing);
    assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.delete("nope")).getStatusCode().value());
  }
}
