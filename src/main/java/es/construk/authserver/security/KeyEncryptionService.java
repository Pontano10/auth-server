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
}
