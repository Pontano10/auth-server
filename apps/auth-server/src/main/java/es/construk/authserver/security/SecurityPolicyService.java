package es.construk.authserver.security;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.SecurityPolicyRepository;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SecurityPolicyService {
  private final SecurityPolicyRepository appRepo;
  private final GlobalSecurityPolicyRepository globalRepo;
  private final ClientRepository clientRepo;

  private static final SecurityPolicy FALLBACK_DEFAULTS =
      new SecurityPolicy(5, 5, 5, 180, 15, 15, null);

  public SecurityPolicy forClient(String clientId) {
    Client client =
        clientRepo
            .findById(clientId)
            .orElseThrow(es.construk.authserver.exception.UnknownClientException::new);
    return forApp(client.getApp());
  }

  public SecurityPolicy forApp(App app) {
    Optional<SecurityPolicyEntity> override = appRepo.findByApp(app);
    return override.map(this::toModel).orElseGet(this::globalDefaults);
  }

  public SecurityPolicy globalDefaults() {
    return globalRepo.findById((short) 1).map(this::toModel).orElse(FALLBACK_DEFAULTS);
  }

  private SecurityPolicy toModel(SecurityPolicyEntity e) {
    return new SecurityPolicy(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail());
  }

  private SecurityPolicy toModel(GlobalSecurityPolicyEntity e) {
    return new SecurityPolicy(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail());
  }
}
