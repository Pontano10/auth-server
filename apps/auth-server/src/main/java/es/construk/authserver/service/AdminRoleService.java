package es.construk.authserver.service;

import es.construk.authserver.data.request.RoleCreateRequest;
import es.construk.authserver.data.response.RoleResponse;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
@RequiredArgsConstructor
public class AdminRoleService {

    private final RoleRepository roleRepository;
    private final AppRepository appRepository;
    private final AuditLogService auditLogService;
    private final AppManagementAccessService appManagementAccessService;
    private final RoleCatalogService catalog;
    private final UserLifecycleEvents events;

    @Transactional(readOnly = true)
    public List<RoleResponse> listRoles(String appCode) {
        appManagementAccessService.requireCanManageApp(appCode);
        return roleRepository.findByAppCode(appCode, Sort.by("name")).stream()
                .map(r -> new RoleResponse(r.getId(), r.getApp().getCode(), r.getName()))
                .toList();
    }

    @Transactional
    public RoleResponse createRole(String appCode, RoleCreateRequest req) {
        App app = findApp(appCode);
        roleRepository.findByAppCodeAndName(appCode, req.name())
                .ifPresent(r -> {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "El rol ya existe en la app");
                });
        Role role = new Role();
        role.setApp(app);
        role.setName(req.name().trim());
        Role saved = roleRepository.save(role);
        auditLogService.record("CREATE_ROLE", "ROLE", saved.getName(), appCode, null);
        events.publishRole(app, UserLifecycleEvents.ROLE_CREATED, saved.getName(), null);
        return new RoleResponse(saved.getId(), appCode, saved.getName());
    }

    @Transactional
    public void deleteRole(String appCode, String roleName) {
        findApp(appCode);
        Role role = roleRepository.findByAppCodeAndName(appCode, roleName)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Rol no encontrado"));

        // P2.27: también cuentan grupos, permisos de endpoints, invitaciones pendientes y registro.
        if (catalog.inUse(role)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Rol en uso por usuarios");
        }
        App app = role.getApp();
        roleRepository.delete(role);
        auditLogService.record("DELETE_ROLE", "ROLE", roleName, appCode, null);
        events.publishRole(app, UserLifecycleEvents.ROLE_DELETED, roleName, null);
    }

    @Transactional
    public RoleResponse updateRole(String appCode, String roleName, RoleCreateRequest req) {
        findApp(appCode);
        Role role = roleRepository.findByAppCodeAndName(appCode, roleName)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Rol no encontrado"));

        String newName = req.name().trim();
        if (newName.equals(role.getName())) {
            return new RoleResponse(role.getId(), appCode, role.getName());
        }

        roleRepository.findByAppCodeAndName(appCode, newName)
                .ifPresent(r -> {
                    if (!r.getId().equals(role.getId())) {
                        throw new ResponseStatusException(HttpStatus.CONFLICT, "El rol ya existe en la app");
                    }
                });

        role.setName(newName);
        Role saved = roleRepository.save(role);
        // P2.27: las invitaciones pendientes siguen sirviendo y la aplicación recibe role.updated.
        catalog.renamed(saved.getApp(), roleName, newName);
        auditLogService.record("UPDATE_ROLE", "ROLE", saved.getName(), appCode,
                String.format("from=%s,to=%s", roleName, newName));
        return new RoleResponse(saved.getId(), appCode, saved.getName());
    }

    /** Locked like the machine catalog (P2.28): concurrent writes to one app's roles queue up. */
    private App findApp(String code) {
        return appRepository.findByCodeForUpdate(code)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
    }
}
