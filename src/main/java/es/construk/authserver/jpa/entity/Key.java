package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.*;

@Entity
@Table(name = "oidc_key")
@Getter
@Setter
@NoArgsConstructor
public class Key {

  @Id
  @Column(name = "kid", length = 50, nullable = false, updatable = false)
  private String kid; // decides tú en la rotación

  @Column(name = "alg", length = 10, nullable = false)
  private String alg; // RS256/ES256

  @Column(name = "active", nullable = false)
  private boolean active = true;

  @Column(name = "published", nullable = false)
  private boolean published = true;

  @Lob
  @Column(name = "public_pem", nullable = false, columnDefinition = "MEDIUMTEXT")
  private String publicPem;

  @Lob
  @Column(name = "private_pem", nullable = false, columnDefinition = "MEDIUMTEXT")
  private String privatePem;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt = Instant.now();
}
