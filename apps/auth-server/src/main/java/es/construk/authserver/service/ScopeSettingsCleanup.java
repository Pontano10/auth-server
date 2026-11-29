package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import es.construk.authserver.jpa.repository.EmailMfaOverrideRepository;
import es.construk.authserver.jpa.repository.LoginMethodPolicyRepository;
import es.construk.authserver.jpa.repository.MfaPolicyRepository;
import es.construk.authserver.jpa.repository.SessionSecurityRepository;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Removes the settings kept by scope key ({@code app:CODE}, {@code client:ID}) when their app or
 * client is deleted (P2.24). Those tables have no foreign key, so without this a later app or
 * client created with the same identifier would silently inherit the old e-mail login, MFA policy,
 * login methods and session settings.
 */
@Service
@RequiredArgsConstructor
public class ScopeSettingsCleanup {
  private final EmailLoginOverrideRepository emailLogin;
  private final EmailMfaOverrideRepository emailMfa;
  private final MfaPolicyRepository mfaPolicies;
  private final LoginMethodPolicyRepository loginMethods;
  private final SessionSecurityRepository sessions;
  private final AuditLogService audit;

  /** Joins the caller's transaction: the settings go only if the client really goes. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void client(String clientId) {
    clear("client:" + clientId);
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void app(String code) {
    clear("app:" + code);
  }

  private void clear(String key) {
    int removed = 0;
    for (var repository : List.of(emailLogin, emailMfa, mfaPolicies, loginMethods, sessions)) {
      if (repository.existsById(key)) {
        repository.deleteById(key);
        removed++;
      }
    }
    if (removed > 0) audit.record("SCOPE_SETTINGS_CLEARED", "SCOPE", key, null, "tables=" + removed);
  }
}
