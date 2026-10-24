package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.io.Serializable;
import java.time.Instant;
import lombok.*;

/** Immutable application evidence, copied with the code and grant; refresh never renews it. */
@Embeddable
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor
public class FactorProof implements Serializable {
  private static final long serialVersionUID = 1L;

  public FactorProof(String method, Instant at, String credentialId, Boolean uv, String policy) {
    this(method, at, credentialId, uv, policy, null);
  }

  @Column(name = "factor_method", length = 64)
  private String method;

  @Column(name = "factor_verified_at")
  private Instant verifiedAt;

  @Column(name = "factor_credential_id", length = 36)
  private String credentialId;

  @Column(name = "factor_uv")
  private Boolean uv;

  @Column(name = "factor_policy", length = 64)
  private String policy;

  @Column(name = "factor_transaction_id", length = 36)
  private String transactionId;
}
