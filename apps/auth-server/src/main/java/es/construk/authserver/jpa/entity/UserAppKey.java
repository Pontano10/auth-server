package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.*;

import java.io.Serializable;

@Embeddable
@Getter @Setter @NoArgsConstructor @AllArgsConstructor
@EqualsAndHashCode
public class UserAppKey implements Serializable {
    @Column(name = "user_id", length = 64, nullable = false)
    private String userId;

    @Column(name = "app_id", nullable = false)
    private Long appId;
}
