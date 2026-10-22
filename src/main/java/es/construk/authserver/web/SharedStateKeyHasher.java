package es.construk.authserver.web;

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

  public String bffSessionId(String sid) {
    return sid == null ? null : hash("auth-bff-session-sid/v1", sid);
  }

  public String bffSubject(String subject) {
    return subject == null ? null : hash("auth-bff-session-sub/v1", subject);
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
