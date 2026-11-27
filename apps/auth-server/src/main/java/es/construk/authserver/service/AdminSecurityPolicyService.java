package es.construk.authserver.service;

import es.construk.authserver.data.request.ClientSecurityPolicyRequest;
import es.construk.authserver.data.request.GlobalSecurityPolicyUpdateRequest;
import es.construk.authserver.data.request.SecurityPolicyConfigRequest;
import es.construk.authserver.data.response.AppSecurityPolicyViewResponse;
import es.construk.authserver.data.response.ClientSecurityPolicyViewResponse;
import es.construk.authserver.data.response.GlobalSecurityPolicyResponse;
import es.construk.authserver.data.response.SecurityPolicyConfigResponse;
import es.construk.authserver.jpa.entity.ClientSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.ClientSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.SecurityPolicyRepository;
import es.construk.authserver.security.PolicyGuardrails;
import es.construk.authserver.security.SecurityPolicy;
import es.construk.authserver.security.SecurityPolicyService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminSecurityPolicyService {
  private static final short GLOBAL_ID = 1;

  private final AppRepository appRepository;
  private final SecurityPolicyRepository appPolicyRepository;
  private final GlobalSecurityPolicyRepository globalPolicyRepository;
  private final SecurityPolicyService securityPolicyService;
  private final ClientRepository clientRepository;
  private final ClientSecurityPolicyRepository clientPolicyRepository;

  /** Where «Exigir MFA» of a scope lives now; absent only in unit tests built by hand. */
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private MfaScopePolicyService mfaScopes;

  // ===== Aplicación =====

  @Transactional(readOnly = true)
  public AppSecurityPolicyViewResponse getAppPolicy(String appCode) {
    var app =
        appRepository
            .findByCode(appCode)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));

    SecurityPolicyConfigResponse globalDefaults = toConfig(securityPolicyService.globalDefaults());
    SecurityPolicyEntity override = appPolicyRepository.findByApp(app).orElse(null);
    SecurityPolicyConfigResponse appOverride = override == null ? null : toConfig(override);
    // Effective values are what the server really applies: resolved and clamped by the guardrails.
    SecurityPolicyConfigResponse effective = toConfig(securityPolicyService.forApp(app));
    return new AppSecurityPolicyViewResponse(
        globalDefaults, appOverride, effective, appOverride != null, securityPolicyService.guardrails());
  }

  @Transactional
  public AppSecurityPolicyViewResponse upsertAppOverride(
      String appCode, SecurityPolicyConfigRequest req) {
    var app =
        appRepository
            .findByCode(appCode)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));

    requireWithinGuardrails(
        req.maxPwdAttempts(), req.maxMfaAttempts(), req.lockPwdMinutes(), req.lockMfaMinutes(),
        req.pwdMaxAgeDays(), req.requireMfa());
    SecurityPolicyEntity entity =
        appPolicyRepository.findByApp(app).orElseGet(SecurityPolicyEntity::new);
    entity.setApp(app);
    apply(entity, req);
    appPolicyRepository.save(entity);
    // «Exigir MFA» now lives in the MFA policy; without it in the request it is left unchanged.
    if (req.requireMfa() != null && mfaScopes != null)
      mfaScopes.legacyRequire("app:" + app.getCode(), req.requireMfa());
    return getAppPolicy(appCode);
  }

  @Transactional
  public void deleteAppOverride(String appCode) {
    var app =
        appRepository
            .findByCode(appCode)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
    appPolicyRepository.findByApp(app).ifPresent(appPolicyRepository::delete);
  }

  // ===== Cliente =====

  @Transactional(readOnly = true)
  public ClientSecurityPolicyViewResponse getClientPolicy(String clientId) {
    var client =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    var own = clientPolicyRepository.findById(clientId).orElse(null);
    return new ClientSecurityPolicyViewResponse(
        toConfig(securityPolicyService.forApp(client.getApp())),
        own == null ? null : toRequest(own),
        toConfig(securityPolicyService.forClient(clientId)),
        own != null,
        securityPolicyService.guardrails());
  }

  @Transactional
  public ClientSecurityPolicyViewResponse upsertClientOverride(
      String clientId, ClientSecurityPolicyRequest req) {
    if (!clientRepository.existsById(clientId)) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado");
    }
    requireWithinGuardrails(
        req.maxPwdAttempts(), req.maxMfaAttempts(), req.lockPwdMinutes(), req.lockMfaMinutes(),
        req.pwdMaxAgeDays(), req.requireMfa());
    var entity =
        clientPolicyRepository.findById(clientId).orElseGet(ClientSecurityPolicyEntity::new);
    entity.setClientId(clientId);
    entity.setMaxPwdAttempts(req.maxPwdAttempts());
    entity.setMaxMfaAttempts(req.maxMfaAttempts());
    entity.setPwdMaxAgeDays(req.pwdMaxAgeDays());
    entity.setLockPwdMinutes(req.lockPwdMinutes());
    entity.setLockMfaMinutes(req.lockMfaMinutes());
    // «Exigir MFA» now lives in the MFA policy; without it in the request it is left unchanged.
    if (req.requireMfa() != null) {
      entity.setRequireMfa(req.requireMfa());
      if (mfaScopes != null) mfaScopes.legacyRequire("client:" + clientId, req.requireMfa());
    }
    clientPolicyRepository.save(entity);
    return getClientPolicy(clientId);
  }

  @Transactional
  public void deleteClientOverride(String clientId) {
    if (!clientRepository.existsById(clientId)) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado");
    }
    clientPolicyRepository.findById(clientId).ifPresent(clientPolicyRepository::delete);
  }

  // ===== Global =====

  @Transactional(readOnly = true)
  public GlobalSecurityPolicyResponse getGlobalPolicy() {
    GlobalSecurityPolicyEntity entity =
        globalPolicyRepository
            .findById(GLOBAL_ID)
            .orElseGet(() -> GlobalSecurityPolicyEntity.builder().id(GLOBAL_ID).build());
    return toResponse(entity);
  }

  @Transactional
  public GlobalSecurityPolicyResponse updateGlobalPolicy(GlobalSecurityPolicyUpdateRequest req) {
    if (req.pwdMinLength() > req.pwdMaxLength()) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "pwdMinLength no puede ser mayor que pwdMaxLength");
    }
    if (Boolean.TRUE.equals(req.pwdRequireSymbol())
        && (req.pwdAllowedSymbols() == null || req.pwdAllowedSymbols().isBlank())) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Debe indicar los símbolos permitidos");
    }

    GlobalSecurityPolicyEntity entity =
        globalPolicyRepository
            .findById(GLOBAL_ID)
            .orElseGet(() -> new GlobalSecurityPolicyEntity());
    entity.setId(GLOBAL_ID);

    // Guardrails first: the global defaults and every override must sit inside them.
    if (req.guardAttemptsMin() != null) entity.setGuardAttemptsMin(req.guardAttemptsMin());
    if (req.guardAttemptsMax() != null) entity.setGuardAttemptsMax(req.guardAttemptsMax());
    if (req.guardLockMinutesMin() != null) entity.setGuardLockMinutesMin(req.guardLockMinutesMin());
    if (req.guardLockMinutesMax() != null) entity.setGuardLockMinutesMax(req.guardLockMinutesMax());
    if (req.guardMaxAgeDaysCap() != null) entity.setGuardMaxAgeDaysCap(req.guardMaxAgeDaysCap());
    if (req.guardRequireMfa() != null) entity.setGuardRequireMfa(req.guardRequireMfa());
    if (req.emailLoginEnabled() != null) entity.setEmailLoginEnabled(req.emailLoginEnabled());
    if (req.emailMfaEnabled() != null) entity.setEmailMfaEnabled(req.emailMfaEnabled());
    if (entity.getGuardAttemptsMin() > entity.getGuardAttemptsMax()
        || entity.getGuardLockMinutesMin() > entity.getGuardLockMinutesMax()) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "El mínimo de un tope no puede superar a su máximo");
    }
    String outside =
        PolicyGuardrails.of(entity)
            .violation(
                req.maxPwdAttempts(), req.maxMfaAttempts(), req.lockPwdMinutes(),
                req.lockMfaMinutes(), req.pwdMaxAgeDays(), null);
    if (outside != null) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Los valores globales quedan fuera de sus topes: " + outside);
    }

    entity.setMaxPwdAttempts(req.maxPwdAttempts());
    entity.setMaxMfaAttempts(req.maxMfaAttempts());
    entity.setPwdHistorySize(req.pwdHistorySize());
    entity.setPwdMaxAgeDays(req.pwdMaxAgeDays());
    entity.setLockPwdMinutes(req.lockPwdMinutes());
    entity.setLockMfaMinutes(req.lockMfaMinutes());
    entity.setContactEmail(trimToNull(req.contactEmail()));

    entity.setPwdMinLength(req.pwdMinLength());
    entity.setPwdMaxLength(req.pwdMaxLength());
    entity.setPwdRequireUpper(req.pwdRequireUpper());
    entity.setPwdRequireLower(req.pwdRequireLower());
    entity.setPwdRequireDigit(req.pwdRequireDigit());
    entity.setPwdRequireSymbol(req.pwdRequireSymbol());
    entity.setPwdAllowedSymbols(req.pwdAllowedSymbols());

    globalPolicyRepository.save(entity);
    return toResponse(entity);
  }

  // ===== helpers =====

  private void requireWithinGuardrails(
      Integer pwdAttempts, Integer mfaAttempts, Integer lockPwd, Integer lockMfa, Integer maxAge,
      Boolean requireMfa) {
    String problem =
        securityPolicyService
            .guardrails()
            .violation(pwdAttempts, mfaAttempts, lockPwd, lockMfa, maxAge, requireMfa);
    if (problem != null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, problem);
  }

  private static void apply(SecurityPolicyEntity entity, SecurityPolicyConfigRequest req) {
    entity.setMaxPwdAttempts(req.maxPwdAttempts());
    entity.setMaxMfaAttempts(req.maxMfaAttempts());
    // pwdHistorySize is ignored on purpose: history is global (one password per user).
    entity.setPwdMaxAgeDays(req.pwdMaxAgeDays());
    entity.setLockPwdMinutes(req.lockPwdMinutes());
    entity.setLockMfaMinutes(req.lockMfaMinutes());
    if (req.requireMfa() != null) entity.setRequireMfa(req.requireMfa());
    entity.setContactEmail(trimToNull(req.contactEmail()));
  }

  private static String trimToNull(String value) {
    if (value == null) return null;
    String t = value.trim();
    return t.isBlank() ? null : t;
  }

  private static SecurityPolicyConfigResponse toConfig(SecurityPolicy pol) {
    return new SecurityPolicyConfigResponse(
        pol.maxPwdAttempts(),
        pol.maxMfaAttempts(),
        pol.pwdHistorySize(),
        pol.pwdMaxAgeDays(),
        pol.lockPwdMinutes(),
        pol.lockMfaMinutes(),
        pol.contactEmail(),
        pol.requireMfa());
  }

  private SecurityPolicyConfigResponse toConfig(SecurityPolicyEntity e) {
    return new SecurityPolicyConfigResponse(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        securityPolicyService.globalDefaults().pwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail(),
        e.isRequireMfa());
  }

  private static ClientSecurityPolicyRequest toRequest(ClientSecurityPolicyEntity e) {
    return new ClientSecurityPolicyRequest(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getRequireMfa());
  }

  private GlobalSecurityPolicyResponse toResponse(GlobalSecurityPolicyEntity e) {
    return new GlobalSecurityPolicyResponse(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail(),
        e.getPwdMinLength(),
        e.getPwdMaxLength(),
        e.isPwdRequireUpper(),
        e.isPwdRequireLower(),
        e.isPwdRequireDigit(),
        e.isPwdRequireSymbol(),
        e.getPwdAllowedSymbols(),
        PolicyGuardrails.of(e),
        e.isEmailLoginEnabled(),
        e.isEmailMfaEnabled());
  }
}
