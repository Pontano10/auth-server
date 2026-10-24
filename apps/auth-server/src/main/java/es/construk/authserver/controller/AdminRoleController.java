package es.construk.authserver.controller;

import es.construk.authserver.data.request.RoleCreateRequest;
import es.construk.authserver.data.response.RoleResponse;
import es.construk.authserver.service.AdminRoleService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminRoleController {

    private final AdminRoleService adminRoleService;

    @GetMapping("/apps/{appCode}/roles")
    public List<RoleResponse> listRoles(@PathVariable String appCode) {
        return adminRoleService.listRoles(appCode);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PostMapping("/superadmin/apps/{appCode}/roles")
    public RoleResponse createRole(@PathVariable String appCode,
                                   @Valid @RequestBody RoleCreateRequest request) {
        return adminRoleService.createRole(appCode, request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{appCode}/roles/{roleName}")
    public RoleResponse updateRole(@PathVariable String appCode,
                                   @PathVariable String roleName,
                                   @Valid @RequestBody RoleCreateRequest request) {
        return adminRoleService.updateRole(appCode, roleName, request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @DeleteMapping("/superadmin/apps/{appCode}/roles/{roleName}")
    public void deleteRole(@PathVariable String appCode,
                           @PathVariable String roleName) {
        adminRoleService.deleteRole(appCode, roleName);
    }
}
