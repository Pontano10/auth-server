package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(
    name = "oidc_passkey",
    uniqueConstraints =
        @UniqueConstraint(name = "ux_passkey_hash", columnNames = "credential_hash"),
    indexes = @Index(name = "ix_passkey_user", columnList = "user_id"))
@Getter
@Setter
public class PasskeyCredential extends RevocableEntity {
  @Column(name = "user_id", length = 64, nullable = false)
  private String userId;

  @Column(name = "rp_id", length = 253, nullable = false)
  private String rpId;

  @Column(name = "credential_hash", length = 64, nullable = false)
  private String credentialHash;

  @Column(name = "credential_id", length = 1366, nullable = false)
  private String credentialId;

  @Column(name = "user_handle", length = 43, nullable = false)
  private String userHandle;

  @Column(name = "public_key_data", length = 4096, nullable = false)
  private byte[] publicKeyData;

  @Column(name = "sign_count", nullable = false)
  private long signCount;

  @Column(name = "uv_initialized", nullable = false)
  private boolean uvInitialized;

  @Column(name = "backup_eligible", nullable = false)
  private boolean backupEligible;

  @Column(name = "backup_state", nullable = false)
  private boolean backupState;

  @Column(length = 256, nullable = false)
  private String transports = "[]";

  @Column(length = 64, nullable = false)
  private String label;

  @Column(name = "last_used_at")
  private Instant lastUsedAt;

  public byte[] getPublicKeyData() {
    return publicKeyData == null ? null : publicKeyData.clone();
  }

  public void setPublicKeyData(byte[] value) {
    publicKeyData = value == null ? null : value.clone();
  }
}
