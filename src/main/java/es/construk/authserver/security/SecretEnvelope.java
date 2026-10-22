package es.construk.authserver.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Authenticated, context-bound encryption using operator keys outside the database (OPS-03).
 *
 * <p>New values are sealed as {@code enc:v2:<keyId>:<data>} with the current key. Previous keys
 * stay readable until every value has been rewrapped; values from before key versioning
 * ({@code enc:v1:}) belong to key id {@code v1}.
 */
@Service
public final class SecretEnvelope {
  private static final String LEGACY_PREFIX = "enc:v1:";
  private static final String PREFIX = "enc:v2:";
  private static final String LEGACY_ID = "v1";
  private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9_-]{1,32}");
  private final Map<String, SecretKeySpec> keys = new LinkedHashMap<>();
  private final String currentId;
  private final SecureRandom random = new SecureRandom();

  public SecretEnvelope(String encodedKey) {
    this(encodedKey, LEGACY_ID, "");
  }

  /**
   * @param previousKeys comma-separated {@code id:base64} pairs that can still be read
   */
  @Autowired
  public SecretEnvelope(
      @Value("${app.key-encryption-key}") String encodedKey,
      @Value("${app.key-encryption-key-id:v1}") String currentId,
      @Value("${app.previous-key-encryption-keys:}") String previousKeys) {
    this.currentId = keyId(currentId);
    keys.put(this.currentId, key(encodedKey, "AUTH_KEY_ENCRYPTION_KEY"));
    if (previousKeys != null && !previousKeys.isBlank()) {
      for (String entry : previousKeys.split(",")) {
        int colon = entry.indexOf(':');
        if (colon < 1)
          throw new IllegalArgumentException(
              "AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS entries must be id:base64");
        String id = keyId(entry.substring(0, colon).trim());
        if (keys.containsKey(id))
          throw new IllegalArgumentException("Duplicate key encryption key id " + id);
        keys.put(id, key(entry.substring(colon + 1).trim(), "AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS"));
      }
    }
  }

  public String currentKeyId() {
    return currentId;
  }

  public String seal(String value, String context) {
    try {
      byte[] nonce = new byte[12];
      random.nextBytes(nonce);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, keys.get(currentId), new GCMParameterSpec(128, nonce));
      cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
      byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
      byte[] combined = Arrays.copyOf(nonce, nonce.length + encrypted.length);
      System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
      return PREFIX + currentId + ":" + Base64.getEncoder().encodeToString(combined);
    } catch (java.security.GeneralSecurityException ex) {
      throw new IllegalStateException("Could not encrypt secret");
    }
  }

  public String open(String value, String context) {
    String id;
    String data;
    if (value != null && value.startsWith(PREFIX)) {
      int colon = value.indexOf(':', PREFIX.length());
      if (colon < 0) throw new IllegalStateException("Could not decrypt secret");
      id = value.substring(PREFIX.length(), colon);
      data = value.substring(colon + 1);
    } else if (value != null && value.startsWith(LEGACY_PREFIX)) {
      id = LEGACY_ID;
      data = value.substring(LEGACY_PREFIX.length());
    } else {
      throw new IllegalStateException("Stored secrets must be encrypted");
    }
    SecretKeySpec key = keys.get(id);
    if (key == null)
      throw new IllegalStateException("Secret sealed with unavailable key encryption key " + id);
    try {
      byte[] combined = Base64.getDecoder().decode(data);
      if (combined.length < 29) throw new IllegalArgumentException();
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, combined, 0, 12));
      cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
      return new String(cipher.doFinal(combined, 12, combined.length - 12), StandardCharsets.UTF_8);
    } catch (java.security.GeneralSecurityException | IllegalArgumentException ex) {
      throw new IllegalStateException("Could not decrypt secret");
    }
  }

  /** True when the value is not sealed with the current key and should be rewrapped. */
  public boolean needsRewrap(String value) {
    return value == null || !value.startsWith(PREFIX + currentId + ":");
  }

  private static String keyId(String id) {
    if (id == null || !KEY_ID.matcher(id).matches())
      throw new IllegalArgumentException(
          "Key encryption key ids must be 1-32 characters of [A-Za-z0-9_-]");
    return id;
  }

  private static SecretKeySpec key(String encodedKey, String name) {
    if (encodedKey == null) throw new IllegalArgumentException(name + " must be Base64 encoded");
    byte[] decoded;
    try {
      decoded = Base64.getDecoder().decode(encodedKey);
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException(name + " must be Base64 encoded");
    }
    if (decoded.length != 32) throw new IllegalArgumentException(name + " must contain 32 bytes");
    var key = new SecretKeySpec(decoded, "AES");
    Arrays.fill(decoded, (byte) 0);
    return key;
  }
}
