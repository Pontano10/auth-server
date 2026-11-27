package es.construk.authserver.service;

import static org.mockito.Mockito.mock;

import es.construk.authserver.bff.BffPortalAdminProperties;
import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.jpa.repository.LoginMethodPolicyRepository;
import org.springframework.beans.factory.ObjectProvider;

/** A real sign-in methods policy over the given mocks, for unit tests of its callers. */
public final class LoginMethodsTestSupport {
  private LoginMethodsTestSupport() {}

  @SuppressWarnings("unchecked")
  public static LoginMethodPolicyService over(
      GlobalSecurityPolicyRepository globals,
      EmailLoginOverrideRepository emailOverrides,
      IdentityProviderRepository providers,
      ClientRepository clients) {
    return new LoginMethodPolicyService(
        mock(LoginMethodPolicyRepository.class),
        emailOverrides == null ? mock(EmailLoginOverrideRepository.class) : emailOverrides,
        globals == null ? mock(GlobalSecurityPolicyRepository.class) : globals,
        providers == null ? mock(IdentityProviderRepository.class) : providers,
        mock(AppRepository.class),
        clients,
        new PasskeyProperties(),
        (ObjectProvider<BffPortalAdminProperties>) mock(ObjectProvider.class),
        mock(AuditLogService.class));
  }
}
