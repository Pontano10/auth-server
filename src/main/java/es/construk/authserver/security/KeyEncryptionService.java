package es.construk.authserver.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/** Signing-key encryption uses its original context, isolated from notification payloads. */
@Service
public final class KeyEncryptionService {
  private static final String CONTEXT = "auth-server/signing-key/v1";
  private final SecretEnvelope envelope;

  @Autowired
  public KeyEncryptionService(SecretEnvelope envelope) {
    this.envelope = envelope;
  }

  public KeyEncryptionService(String encodedKey) {
    this(new SecretEnvelope(encodedKey));
  }

  public String encrypt(String pem) {
    return envelope.seal(pem, CONTEXT);
  }

  public String decrypt(String value) {
    return envelope.open(value, CONTEXT);
  }

  /** True for plaintext PEMs and for values sealed with a previous key encryption key. */
  public boolean needsRewrap(String value) {
    return envelope.needsRewrap(value);
  }

  public String currentKeyId() {
    return envelope.currentKeyId();
  }
}
