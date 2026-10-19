package es.construk.authserver.service;

import es.construk.authserver.data.request.GlobalSecurityPolicyUpdateRequest;
import es.construk.authserver.data.request.SecurityPolicyConfigRequest;
import es.construk.authserver.data.response.AppSecurityPolicyViewResponse;
import es.construk.authserver.data.response.GlobalSecurityPolicyResponse;
import es.construk.authserver.data.response.SecurityPolicyConfigResponse;
import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.SecurityPolicyEntity;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.SecurityPolicyRepository;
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
    SecurityPolicyConfigResponse effective = appOverride != null ? appOverride : globalDefaults;
    return new AppSecurityPolicyViewResponse(
        globalDefaults, appOverride, effective, appOverride != null);
  }

  @Transactional
  public AppSecurityPolicyViewResponse upsertAppOverride(
      String appCode, SecurityPolicyConfigRequest req) {
    var app =
        appRepository
            .findByCode(appCode)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));

    SecurityPolicyEntity entity =
        appPolicyRepository.findByApp(app).orElseGet(SecurityPolicyEntity::new);
    entity.setApp(app);
    apply(entity, req);
    appPolicyRepository.save(entity);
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

  private static void apply(SecurityPolicyEntity entity, SecurityPolicyConfigRequest req) {
    entity.setMaxPwdAttempts(req.maxPwdAttempts());
    entity.setMaxMfaAttempts(req.maxMfaAttempts());
    entity.setPwdHistorySize(req.pwdHistorySize());
    entity.setPwdMaxAgeDays(req.pwdMaxAgeDays());
    entity.setLockPwdMinutes(req.lockPwdMinutes());
    entity.setLockMfaMinutes(req.lockMfaMinutes());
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
        pol.contactEmail());
  }

  private static SecurityPolicyConfigResponse toConfig(SecurityPolicyEntity e) {
    return new SecurityPolicyConfigResponse(
        e.getMaxPwdAttempts(),
        e.getMaxMfaAttempts(),
        e.getPwdHistorySize(),
        e.getPwdMaxAgeDays(),
        e.getLockPwdMinutes(),
        e.getLockMfaMinutes(),
        e.getContactEmail());
  }

  private static GlobalSecurityPolicyResponse toResponse(GlobalSecurityPolicyEntity e) {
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
        e.getPwdAllowedSymbols());
  }
}
