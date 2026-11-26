package es.construk.authserver.web;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** HMAC pseudonyms keep account, client, origin, SID and subject values out of shared tables. */
@Component
public final class SharedStateKeyHasher {
  private final SecretKeySpec key;

  public SharedStateKeyHasher(@Value("${app.pepper}") String pepper) {
    key = new SecretKeySpec(pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
  }

  public String rateLimitKey(String value) {
    return hash("auth-rate-limit/v1", value);
  }

  public String bffLoginSource(String remoteAddress) {
    return hash("auth-bff-login-source/v1", remoteAddress);
  }

  public String bffSessionId(String sid) {
    return sid == null ? null : hash("auth-bff-session-sid/v1", sid);
  }

  public String bffSubject(String subject) {
    return subject == null ? null : hash("auth-bff-session-sub/v1", subject);
  }

  /** Stable, secret-keyed PostgreSQL advisory-lock key for one OP session. */
  public AdvisoryLockKey authorizationSessionLock(String sessionId) {
    byte[] digest = java.util.HexFormat.of().parseHex(hash("auth-op-session-lock/v1", sessionId));
    var key = ByteBuffer.wrap(digest);
    return new AdvisoryLockKey(key.getInt(), key.getInt());
  }

  public record AdvisoryLockKey(int first, int second) {}

  /**
   * Legacy secret of an open-registration link (P2.18), keyed by the request id. Only for intents
   * queued before the random secret travelled sealed in the outbox payload (hito 26-11-2026):
   * new requests never use it, so the pepper alone cannot mint their links.
   */
  public String registrationLinkSecret(String requestId) {
    byte[] digest = HexFormat.of().parseHex(hash("auth-self-registration-link/v1", requestId));
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
  }

  private String hash(String namespace, String value) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(key);
      return HexFormat.of()
          .formatHex(
              mac.doFinal((namespace + "\n" + value).getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException ex) {
      throw new IllegalStateException("Shared-state key hashing is unavailable", ex);
    }
  }
}
