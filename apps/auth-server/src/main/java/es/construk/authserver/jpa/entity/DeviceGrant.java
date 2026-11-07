package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** RFC 8628 device authorization request. Codes are stored only as digests. */
@Entity
@Table(name = "oidc_device_grant")
@Getter
@Setter
@NoArgsConstructor
public class DeviceGrant {
  public static final String PENDING = "PENDING";
  public static final String APPROVED = "APPROVED";
  public static final String DENIED = "DENIED";
  public static final String CONSUMED = "CONSUMED";

  @Id
  @Column(name = "id", length = 36, nullable = false, updatable = false)
  private String id;

  @Column(name = "device_code_hash", length = 128, nullable = false, unique = true)
  private String deviceCodeHash;

  @Column(name = "user_code_hash", length = 128, nullable = false, unique = true)
  private String userCodeHash;

  @Column(name = "client_id", length = 100, nullable = false)
  private String clientId;

  @Column(name = "scopes", length = 512, nullable = false)
  private String scopes;

  @Column(name = "status", length = 16, nullable = false)
  private String status = PENDING;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(name = "poll_interval", nullable = false)
  private int pollInterval;

  @Column(name = "last_poll_at")
  private Instant lastPollAt;

  @Column(name = "requester_ip", length = 64)
  private String requesterIp;

  /** Authorization code and PKCE verifier of an approved request; erased once redeemed. */
  @Column(name = "auth_code", length = 256)
  private String authCode;

  @Column(name = "code_verifier", length = 128)
  private String codeVerifier;
}
