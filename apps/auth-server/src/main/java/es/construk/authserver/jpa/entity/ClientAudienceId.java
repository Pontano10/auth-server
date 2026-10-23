package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.util.Objects;

@Getter
@Setter
@Embeddable
@NoArgsConstructor
public class ClientAudienceId implements Serializable {

    @Column(name = "client_id", nullable = false, length = 100)
    private String clientId;

    @Column(name = "aud_id", nullable = false)
    private Long audId;

    public ClientAudienceId(String clientId, Long audId) {
        this.clientId = clientId;
        this.audId = audId;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ClientAudienceId that)) return false;
        return Objects.equals(clientId, that.clientId) && Objects.equals(audId, that.audId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(clientId, audId);
    }
}

