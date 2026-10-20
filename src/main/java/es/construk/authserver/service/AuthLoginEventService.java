package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.AuthLoginEventRepository;
import es.construk.authserver.jpa.repository.AuthSuccessLoginRepository;
import jakarta.annotation.PostConstruct;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthLoginEventService {
  private final AuthLoginEventRepository eventsRepo;
  private final AuthSuccessLoginRepository successRepo;

  @Value("${app.pepper}")
  private String pepper; // para hash ip/ua/device

  @PostConstruct
  void validatePepper() {
    if (pepper == null || pepper.length() < 32)
      throw new IllegalArgumentException("AUTH_AUDIT_PEPPER must contain at least 32 characters");
  }

  public AuthLoginEventService(
      AuthLoginEventRepository eventsRepo, AuthSuccessLoginRepository successRepo) {
    this.eventsRepo = eventsRepo;
    this.successRepo = successRepo;
  }

  @Transactional
  public void logEvent(
      String userId,
      String clientId,
      String kind,
      boolean ok,
      String reason,
      String ip,
      String ua) {
    eventsRepo.insertNative(userId, clientId, kind, ok, reason, hash(ip), hash(ua));
    es.construk.authserver.ops.AuthMetrics.factor(kind, ok, reason);
  }

  @Transactional
  public void logSuccessLogin(
      String userId,
      String clientId,
      String ip,
      String ua,
      String deviceId,
      String imei,
      String appVersion) {
    successRepo.insertNative(
        userId,
        clientId,
        hash(ip),
        hash(ua),
        hash(deviceId),
        hash(imei),
        appVersion == null ? null : appVersion.substring(0, Math.min(64, appVersion.length())));
  }

  private byte[] hash(String s) {
    if (s == null) return null;
    try {
      var mac = javax.crypto.Mac.getInstance("HmacSHA256");
      mac.init(
          new javax.crypto.spec.SecretKeySpec(
              pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return mac.doFinal(s.getBytes(StandardCharsets.UTF_8));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException("HmacSHA256 not available", e);
    }
  }
}
