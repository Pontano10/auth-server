package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.RolePermission;
import es.construk.authserver.jpa.entity.RolePermissionId;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RolePermissionRepository extends JpaRepository<RolePermission, RolePermissionId> {
    List<RolePermission> findByEndpointPolicy_Id(Long endpointPolicyId);

    void deleteByEndpointPolicy_Id(Long endpointPolicyId);

    boolean existsByRole_Id(Long roleId);
}
