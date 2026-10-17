package es.construk.authserver.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.*;

import java.io.Serializable;
import java.util.Objects;

@Embeddable
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RolePermissionId implements Serializable {

    @Column(name = "role_id", nullable = false)
    private Long roleId;

    @Column(name = "endpoint_policy_id", nullable = false)
    private Long endpointPolicyId;

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof RolePermissionId that)) return false;
        return Objects.equals(roleId, that.roleId)
                && Objects.equals(endpointPolicyId, that.endpointPolicyId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(roleId, endpointPolicyId);
    }
}
