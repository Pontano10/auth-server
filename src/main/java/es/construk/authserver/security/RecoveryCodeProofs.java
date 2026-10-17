package es.construk.authserver.security;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public final class RecoveryCodeProofs {
  private final SecretKeySpec key;

  public RecoveryCodeProofs(@Value("${app.pepper}") String pepper) {
    key = new SecretKeySpec(pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
  }

  public String digest(String user, String batch, String id, String secret) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(key);
      return HexFormat.of()
          .formatHex(
              mac.doFinal(
                  ("factor-recovery/v1\n" + user + "\n" + batch + "\n" + id + "\n" + secret)
                      .getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException ex) {
      throw new IllegalStateException("Recovery digest unavailable", ex);
    }
  }
}
