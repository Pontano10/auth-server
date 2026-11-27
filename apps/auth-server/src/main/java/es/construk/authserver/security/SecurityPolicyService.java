package es.construk.authserver.security;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ClientSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.ClientSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.SecurityPolicyRepository;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Resuelve los límites efectivos con la precedencia cliente &gt; aplicación &gt; global y los acota con
 * los topes (guardarraíles) del ámbito global. El historial de contraseñas es siempre el global:
 * pertenece a la contraseña, que es única por usuario.
 */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SecurityPolicyService {
  private final SecurityPolicyRepository appRepo;
  private final GlobalSecurityPolicyRepository globalRepo;
  private final ClientRepository clientRepo;
  private final ClientSecurityPolicyRepository clientPolicyRepo;
  private final es.construk.authserver.jpa.repository.MfaPolicyRepository mfaPolicyRepo;

  private static final SecurityPolicy FALLBACK_DEFAULTS =
      new SecurityPolicy(5, 5, 5, 180, 15, 15, null);

  public SecurityPolicy forClient(String clientId) {
    Client client =
        clientRepo
            .findById(clientId)
            .orElseThrow(es.construk.authserver.exception.UnknownClientException::new);
    SecurityPolicy base = unclamped(client.getApp());
    SecurityPolicy own = withClientOverride(base, clientPolicyRepo.findById(clientId).orElse(null));
    return clamp(withRequireMfa(own, clientRequireMfa(client, own.requireMfa())));
  }

  public SecurityPolicy forApp(App app) {
    return clamp(unclamped(app));
  }

  public SecurityPolicy globalDefaults() {
    return globalRepo.findById((short) 1).map(this::toModel).orElse(FALLBACK_DEFAULTS);
  }

  public PolicyGuardrails guardrails() {
    return globalRepo.findById((short) 1).map(PolicyGuardrails::of).orElse(PolicyGuardrails.DEFAULTS);
  }

  /**
   * «Exigir MFA» of one client: its own value in the MFA policy, else the old per-client switch (on
   * means on), else what its limits row or application say. Kept in this record so every view of
   * the limits shows the same answer the sign-in applies.
   */
  private boolean clientRequireMfa(Client client, boolean inherited) {
    Boolean own = ownRequireMfa("client:" + client.getClientId());
    if (own != null) return own;
    return client.isRequireMfa() || inherited;
  }

  /** The value a scope sets in the MFA policy table; null when it inherits. */
  private Boolean ownRequireMfa(String scopeKey) {
    if (mfaPolicyRepo == null) return null;
    return mfaPolicyRepo.findById(scopeKey).map(e -> e.getRequireMfa()).orElse(null);
  }

  private static SecurityPolicy withRequireMfa(SecurityPolicy p, boolean requireMfa) {
    return new SecurityPolicy(
        p.maxPwdAttempts(),
        p.maxMfaAttempts(),
        p.pwdHistorySize(),
        p.pwdMaxAgeDays(),
        p.lockPwdMinutes(),
        p.lockMfaMinutes(),
        p.contactEmail(),
        requireMfa);
  }

  private SecurityPolicy unclamped(App app) {
    SecurityPolicy limits = unclampedLimits(app);
    Boolean own = app == null ? null : ownRequireMfa("app:" + app.getCode());
    return own == null ? limits : withRequireMfa(limits, own);
  }

  private SecurityPolicy unclampedLimits(App app) {
    Optional<SecurityPolicyEntity> override = appRepo.findByApp(app);
    SecurityPolicy global = globalDefaults();
    return override
        .map(
            e ->
                new SecurityPolicy(
                    e.getMaxPwdAttempts(),
                    e.getMaxMfaAttempts(),
                    global.pwdHistorySize(),
                    e.getPwdMaxAgeDays(),
                    e.getLockPwdMinutes(),
                    e.getLockMfaMinutes(),
                    e.getContactEmail(),
                    e.isRequireMfa()))
        .orElse(global);
  }

  private static SecurityPolicy withClientOverride(
      SecurityPolicy b, ClientSecurityPolicyEntity c) {
    if (c == null) return b;
    return new SecurityPolicy(
        c.getMaxPwdAttempts() != null ? c.getMaxPwdAttempts() : b.maxPwdAttempts(),
        c.getMaxMfaAttempts() != null ? c.getMaxMfaAttempts() : b.maxMfaAttempts(),
        b.pwdHistorySize(),
        c.getPwdMaxAgeDays() != null ? c.getPwdMaxAgeDays() : b.pwdMaxAgeDays(),
        c.getLockPwdMinutes() != null ? c.getLockPwdMinutes() : b.lockPwdMinutes(),
        c.getLockMfaMinutes() != null ? c.getLockMfaMinutes() : b.lockMfaMinutes(),
        b.contactEmail(),
        c.getRequireMfa() != null ? c.getRequireMfa() : b.requireMfa());
  }

  private SecurityPolicy clamp(SecurityPolicy p) {
    PolicyGuardrails g = guardrails();
    return new SecurityPolicy(
        g.attempts(p.maxPwdAttempts()),
        g.attempts(p.maxMfaAttempts()),
        p.pwdHistorySize(),
        g.maxAgeDays(p.pwdMaxAgeDays()),
        g.lockMinutes(p.lockPwdMinutes()),
        g.lockMinutes(p.lockMfaMinutes()),
        p.contactEmail(),
        p.requireMfa() || g.requireMfa());
  }

  private SecurityPolicy toModel(GlobalSecurityPolicyEntity e) {
    return new SecurityPolicy(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail(),
        false);
  }
}
