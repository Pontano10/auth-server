package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "oidc_role_permission")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RolePermission {

    @EmbeddedId
    private RolePermissionId id;

    /**
     * FK a oidc_role.id
     */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @MapsId("roleId")
    @JoinColumn(name = "role_id",
            nullable = false,
            foreignKey = @ForeignKey(name = "oidc_role_permission_ibfk_1"))
    private Role role;   // 👈 cambia al nombre real de tu entidad de roles

    /**
     * FK a oidc_endpoint_policy.id
     */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @MapsId("endpointPolicyId")
    @JoinColumn(name = "endpoint_policy_id",
            nullable = false,
            foreignKey = @ForeignKey(name = "oidc_role_permission_ibfk_2"))
    private EndpointPolicy endpointPolicy;
}
