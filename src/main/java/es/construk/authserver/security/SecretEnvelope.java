package es.construk.authserver.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** Authenticated, context-bound encryption using an operator key outside the database. */
@Service
public final class SecretEnvelope {
  private static final String PREFIX = "enc:v1:";
  private final SecretKeySpec key;
  private final SecureRandom random = new SecureRandom();

  public SecretEnvelope(@Value("${app.key-encryption-key}") String encodedKey) {
    byte[] decoded;
    try {
      decoded = Base64.getDecoder().decode(encodedKey);
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException("AUTH_KEY_ENCRYPTION_KEY must be Base64 encoded");
    }
    if (decoded.length != 32)
      throw new IllegalArgumentException("AUTH_KEY_ENCRYPTION_KEY must contain 32 bytes");
    key = new SecretKeySpec(decoded, "AES");
    Arrays.fill(decoded, (byte) 0);
  }

  public String seal(String value, String context) {
    try {
      byte[] nonce = new byte[12];
      random.nextBytes(nonce);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
      cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
      byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
      byte[] combined = Arrays.copyOf(nonce, nonce.length + encrypted.length);
      System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
      return PREFIX + Base64.getEncoder().encodeToString(combined);
    } catch (java.security.GeneralSecurityException ex) {
      throw new IllegalStateException("Could not encrypt secret");
    }
  }

  public String open(String value, String context) {
    if (value == null || !value.startsWith(PREFIX))
      throw new IllegalStateException("Stored secrets must be encrypted");
    try {
      byte[] combined = Base64.getDecoder().decode(value.substring(PREFIX.length()));
      if (combined.length < 29) throw new IllegalArgumentException();
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, combined, 0, 12));
      cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
      return new String(cipher.doFinal(combined, 12, combined.length - 12), StandardCharsets.UTF_8);
    } catch (java.security.GeneralSecurityException | IllegalArgumentException ex) {
      throw new IllegalStateException("Could not decrypt secret");
    }
  }
}
