package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AppSelfRegistrationRepository;
import es.construk.authserver.jpa.repository.InvitationRepository;
import es.construk.authserver.jpa.repository.RolePermissionRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Catálogo de roles de una aplicación gestionado por su cliente de máquina (P2.27): alta, cambio
 * de nombre o descripción, baja si no está en uso y sincronización declarativa que nunca borra.
 * También reúne lo que comparte con el portal: qué es «en uso», qué hacer con las invitaciones al
 * renombrar y los eventos del webhook. Los roles de una aplicación solo dan permisos en ella; la
 * administración de Auth Server va por roles globales y administradores de aplicación, que una
 * máquina no puede tocar ({@code MachineAccessService} rechaza {@code GLOBAL}).
 */
@Service
@RequiredArgsConstructor
public class RoleCatalogService {
  /** Roles que una aplicación puede tener por la API de máquina. */
  public static final int MAX_ROLES_PER_APP = 200;

  /** Mismo límite que {@code oidc_invitation.role_name}; sin espacios para que viaje bien en claims y URL. */
  static final Pattern NAME = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$");

  static final int MAX_DESCRIPTION = 255;

  public record RoleView(String name, String description) {}

  public record ExtraRole(String name, String description, boolean inUse) {}

  public record RoleRequest(String name, String description) {}

  public record SyncRequest(List<RoleRequest> roles, Boolean dryRun) {}

  /**
   * Resultado de sincronizar: {@code extra} son los roles que existen y no vienen en la lista;
   * nunca se borran solos, se informan para que alguien decida.
   */
  public record SyncResult(
      boolean dryRun,
      List<String> created,
      List<String> updated,
      List<String> unchanged,
      List<ExtraRole> extra) {}

  private final RoleRepository roles;
  private final AppRepository apps;
  private final UserRoleRepository userRoles;
  private final UserGroupRepository groups;
  private final RolePermissionRepository permissions;
  private final InvitationRepository invitations;
  private final AppSelfRegistrationRepository selfRegistration;
  private final UserLifecycleEvents events;
  private final AuditLogService audit;

  @Transactional(readOnly = true)
  public List<RoleView> list(String appCode) {
    app(appCode);
    return roles.findByAppCode(appCode, Sort.by("name")).stream()
        .map(r -> new RoleView(r.getName(), r.getDescription()))
        .toList();
  }

  @Transactional
  public RoleView create(String appCode, RoleRequest request) {
    if (request == null) throw error(HttpStatus.BAD_REQUEST, "invalid_request");
    var app = lockedApp(appCode);
    String name = validName(request.name());
    String description = validDescription(request.description());
    if (roles.findByAppCodeAndName(appCode, name).isPresent())
      throw error(HttpStatus.CONFLICT, "role_exists");
    if (roles.findByAppCode(appCode).size() >= MAX_ROLES_PER_APP)
      throw error(HttpStatus.CONFLICT, "too_many_roles");
    var role = save(app, name, description);
    return new RoleView(role.getName(), role.getDescription());
  }

  /** {@code name} o {@code description} nulos se conservan; descripción vacía la borra. */
  @Transactional
  public RoleView update(String appCode, String roleName, RoleRequest request) {
    if (request == null) throw error(HttpStatus.BAD_REQUEST, "invalid_request");
    var app = lockedApp(appCode);
    var role = existing(appCode, roleName);
    String previous = role.getName();
    boolean changed = false;
    if (request.name() != null && !request.name().equals(previous)) {
      String name = validName(request.name());
      if (roles.findByAppCodeAndName(appCode, name).isPresent())
        throw error(HttpStatus.CONFLICT, "role_exists");
      role.setName(name);
      changed = true;
    }
    if (request.description() != null) {
      String description = validDescription(request.description());
      if (!Objects.equals(description, role.getDescription())) {
        role.setDescription(description);
        changed = true;
      }
    }
    if (!changed) return new RoleView(role.getName(), role.getDescription());
    roles.save(role);
    if (!previous.equals(role.getName())) {
      renamed(app, previous, role.getName());
      audit.record(
          "UPDATE_ROLE", "ROLE", role.getName(), appCode, "from=" + previous + ",to=" + role.getName());
    } else {
      audit.record("UPDATE_ROLE", "ROLE", role.getName(), appCode, "description");
      events.publishRole(app, UserLifecycleEvents.ROLE_UPDATED, role.getName(), null);
    }
    return new RoleView(role.getName(), role.getDescription());
  }

  @Transactional
  public void delete(String appCode, String roleName) {
    var app = lockedApp(appCode);
    var role = existing(appCode, roleName);
    if (inUse(role)) throw error(HttpStatus.CONFLICT, "role_in_use");
    roles.delete(role);
    audit.record("DELETE_ROLE", "ROLE", roleName, appCode, null);
    events.publishRole(app, UserLifecycleEvents.ROLE_DELETED, roleName, null);
  }

  /**
   * Deja el catálogo con, al menos, los roles de la lista: crea los que faltan y actualiza la
   * descripción de los que la traen distinta. Con {@code dryRun} no guarda nada. Todo o nada.
   */
  @Transactional
  public SyncResult sync(String appCode, SyncRequest request) {
    if (request == null || request.roles() == null) throw error(HttpStatus.BAD_REQUEST, "invalid_request");
    boolean dryRun = Boolean.TRUE.equals(request.dryRun());
    var app = dryRun ? app(appCode) : lockedApp(appCode);
    Map<String, RoleRequest> wanted = new LinkedHashMap<>();
    for (RoleRequest item : request.roles()) {
      if (item == null) throw error(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_role_name");
      String name = validName(item.name());
      validDescription(item.description());
      if (wanted.put(name, item) != null) throw error(HttpStatus.UNPROCESSABLE_ENTITY, "duplicate_role");
    }
    Map<String, Role> current = new LinkedHashMap<>();
    for (Role r : roles.findByAppCode(appCode, Sort.by("name"))) current.put(r.getName(), r);
    List<String> created = new ArrayList<>();
    List<String> updated = new ArrayList<>();
    List<String> unchanged = new ArrayList<>();
    for (var entry : wanted.entrySet()) {
      Role existing = current.get(entry.getKey());
      String description = validDescription(entry.getValue().description());
      if (existing == null) created.add(entry.getKey());
      else if (entry.getValue().description() != null
          && !Objects.equals(description, existing.getDescription())) updated.add(entry.getKey());
      else unchanged.add(entry.getKey());
    }
    if (current.size() + created.size() > MAX_ROLES_PER_APP)
      throw error(HttpStatus.CONFLICT, "too_many_roles");
    Set<String> listed = new HashSet<>(wanted.keySet());
    List<ExtraRole> extra =
        current.values().stream()
            .filter(r -> !listed.contains(r.getName()))
            .map(r -> new ExtraRole(r.getName(), r.getDescription(), inUse(r)))
            .toList();
    if (!dryRun) {
      for (String name : created) save(app, name, validDescription(wanted.get(name).description()));
      for (String name : updated) {
        Role r = current.get(name);
        r.setDescription(validDescription(wanted.get(name).description()));
        roles.save(r);
        audit.record("UPDATE_ROLE", "ROLE", name, appCode, "description");
        events.publishRole(app, UserLifecycleEvents.ROLE_UPDATED, name, null);
      }
      if (!created.isEmpty() || !updated.isEmpty())
        audit.record(
            "SYNC_ROLES", "APP", appCode, appCode,
            "created=" + created.size() + ",updated=" + updated.size() + ",extra=" + extra.size());
    }
    return new SyncResult(dryRun, created, updated, unchanged, extra);
  }

  // === Compartido con el portal ===

  /** En uso: personas, grupos, permisos de endpoints, invitaciones pendientes o registro abierto. */
  @Transactional(readOnly = true)
  public boolean inUse(Role role) {
    return userRoles.existsByRole_Id(role.getId())
        || groups.existsByRoles_Id(role.getId())
        || permissions.existsByRole_Id(role.getId())
        || selfRegistration.existsByDefaultRoleId(role.getId())
        || invitations.findPendingForApp(role.getApp().getCode(), Instant.now()).stream()
            .anyMatch(i -> role.getName().equals(i.getRoleName()));
  }

  /** Tras renombrar: las invitaciones pendientes siguen sirviendo y se avisa a la aplicación. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void renamed(App app, String previous, String name) {
    for (var invitation : invitations.findPendingForApp(app.getCode(), Instant.now()))
      if (previous.equals(invitation.getRoleName())) {
        invitation.setRoleName(name);
        invitations.save(invitation);
      }
    events.publishRole(app, UserLifecycleEvents.ROLE_UPDATED, name, previous);
  }

  private Role save(App app, String name, String description) {
    var role = new Role();
    role.setApp(app);
    role.setName(name);
    role.setDescription(description);
    role = roles.save(role);
    audit.record("CREATE_ROLE", "ROLE", name, app.getCode(), null);
    events.publishRole(app, UserLifecycleEvents.ROLE_CREATED, name, null);
    return role;
  }

  private Role existing(String appCode, String roleName) {
    return roles
        .findByAppCodeAndName(appCode, roleName)
        .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "role_not_found"));
  }

  /**
   * The app with its row locked until the transaction ends (P2.28): two writes to the catalog of
   * one app never overlap, so a create or sync that arrives second sees the role the first one
   * made and answers {@code role_exists} or "unchanged" instead of failing on the unique key.
   */
  private App lockedApp(String appCode) {
    return apps.findByCodeForUpdate(appCode)
        .filter(a -> !"GLOBAL".equals(a.getCode()))
        .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "not_found"));
  }

  private App app(String appCode) {
    return apps.findByCode(appCode)
        .filter(a -> !"GLOBAL".equals(a.getCode()))
        .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "not_found"));
  }

  static String validName(String name) {
    if (name == null || !NAME.matcher(name).matches())
      throw error(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_role_name");
    return name;
  }

  static String validDescription(String description) {
    if (description == null) return null;
    String clean = description.strip();
    if (clean.length() > MAX_DESCRIPTION || clean.chars().anyMatch(Character::isISOControl))
      throw error(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_description");
    return clean.isEmpty() ? null : clean;
  }

  private static ResponseStatusException error(HttpStatus status, String code) {
    return new ResponseStatusException(status, code);
  }
}
