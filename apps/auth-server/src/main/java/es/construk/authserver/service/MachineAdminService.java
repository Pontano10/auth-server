package es.construk.authserver.service;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.data.response.ProvisionUserResponse;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.AttributeDef;
import es.construk.authserver.jpa.entity.GroupAttribute;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserAttribute;
import es.construk.authserver.jpa.entity.UserGroup;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.GroupAttributeRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserAttributeRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Administración de personas y grupos por un cliente de máquina de una aplicación (P2.23). Todo
 * queda dentro de su aplicación: solo personas vinculadas a ella, solo sus roles y atributos y solo
 * los grupos de los que la aplicación es propietaria. La autorización (audiencia, scope y
 * aplicación del cliente) ya la hizo {@code MachineAccessService}; aquí se aplican los límites de
 * los datos. Una persona inexistente o de otra aplicación da el mismo 404.
 */
@Service
@RequiredArgsConstructor
public class MachineAdminService {
  private static final Pattern SLUG = Pattern.compile("^[a-z][a-z0-9_-]{1,39}$");
  /** Groups one application may own through the machine API, so one client cannot use up the global cap. */
  static final int MAX_GROUPS_PER_APP = 200;

  public record GroupView(
      String slug, String name, boolean enabled, boolean owned, Map<String, Object> attributes) {}

  public record GroupMember(String userId, String username, String email) {}

  public record AttributeView(String key, String type, String value) {}

  private final ProvisioningService provisioning;
  private final UserRepository users;
  private final UserRoleRepository userRoles;
  private final RoleRepository roles;
  private final AppRepository apps;
  private final UserGroupRepository groups;
  private final GroupAttributeRepository groupValues;
  private final AttributeDefRepository defs;
  private final UserAttributeRepository userValues;
  private final AppUserLinks links;
  private final AppBlockService blocks;
  private final PasswordRecoveryRequests recovery;
  private final InvitationService invitations;
  private final AuditLogService audit;
  private final UserLifecycleEvents events;

  // === Personas ===

  /**
   * Alta o edición. Una máquina nunca fija contraseñas: la persona nueva recibe una aleatoria y
   * entra por invitación, recuperación o federación.
   */
  @Transactional
  public ProvisionUserResponse provision(String appCode, ProvisionUserRequest req) {
    if (req.tempPassword() != null && !req.tempPassword().isBlank())
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "temp_password_not_allowed");
    var result = provisioning.provisionUser(appCode, req);
    audit.record("MACHINE_PROVISION_USER", "USER", result.userId(), appCode, null);
    return result;
  }

  /**
   * Quita a la persona de la aplicación: sus roles directos y atributos de la aplicación, sus
   * grupos propiedad de la aplicación y sus sesiones en ella. La cuenta global no se toca.
   */
  @Transactional
  public void removeFromApp(String appCode, String userId) {
    var user = linked(appCode, userId);
    blocks.revokeSessions(appCode, user.getUserId());
    for (UserRole ur : userRoles.findByIdUserId(user.getUserId()))
      if (appCode.equals(ur.getRole().getApp().getCode())) userRoles.delete(ur);
    for (UserAttribute v : userValues.findForUserAndApp(user.getUserId(), appCode)) userValues.delete(v);
    Long appId = app(appCode).getId();
    for (UserGroup g : groups.findAllForUser(user.getUserId()))
      if (appId.equals(g.getOwnerAppId())) {
        g.getMembers().remove(user.getUserId());
        g.getAdmins().remove(user.getUserId());
        groups.save(g);
      }
    audit.record("MACHINE_REMOVE_USER_FROM_APP", "USER", user.getUserId(), appCode, null);
    events.publishRolesChanged(user.getUserId(), app(appCode));
  }

  @Transactional
  public void grantRole(String appCode, String userId, String roleName) {
    var user = linked(appCode, userId);
    var role =
        roles
            .findByAppCodeAndName(appCode, roleName)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "role_not_found"));
    if (userRoles.existsByUserIdAndAppCodeAndRoleName(user.getUserId(), appCode, roleName)) return;
    var ur = new UserRole();
    ur.setId(new UserRoleId(user.getUserId(), role.getId()));
    ur.setUser(user);
    ur.setRole(role);
    userRoles.save(ur);
    audit.record("ADD_USER_ROLE", "USER", user.getUserId(), appCode, roleName);
    events.publishRolesChanged(user.getUserId(), role.getApp());
  }

  @Transactional
  public void revokeRole(String appCode, String userId, String roleName) {
    var user = linked(appCode, userId);
    for (UserRole ur : userRoles.findByIdUserId(user.getUserId()))
      if (appCode.equals(ur.getRole().getApp().getCode()) && ur.getRole().getName().equals(roleName)) {
        userRoles.delete(ur);
        audit.record("REMOVE_USER_ROLE", "USER", user.getUserId(), appCode, roleName);
        events.publishRolesChanged(user.getUserId(), ur.getRole().getApp());
      }
  }

  @Transactional(readOnly = true)
  public List<AttributeView> attributes(String appCode, String userId) {
    var user = linked(appCode, userId);
    Map<String, String> current = new LinkedHashMap<>();
    for (UserAttribute v : userValues.findForUserAndApp(user.getUserId(), appCode))
      current.put(v.getDef().getKey(), v.getValue());
    return defs.findByApp_CodeOrderByKey(appCode).stream()
        .map(d -> new AttributeView(d.getKey(), d.getType().name(), current.get(d.getKey())))
        .toList();
  }

  /** Fija (o, con valor vacío, borra) el valor de la persona para un atributo de la aplicación. */
  @Transactional
  public AttributeView setAttribute(String appCode, String userId, String key, String raw) {
    var user = linked(appCode, userId);
    var def = def(appCode, key);
    String value = raw == null ? "" : raw.strip();
    var existing = userValues.findByUserIdAndDef_Id(user.getUserId(), def.getId());
    if (value.isEmpty()) {
      existing.ifPresent(userValues::delete);
      audit.record("CLEAR_USER_ATTRIBUTE", "USER", user.getUserId(), appCode, def.getKey());
      return new AttributeView(def.getKey(), def.getType().name(), null);
    }
    value = AttributeValues.validate(def.getType(), value);
    var attribute = existing.orElseGet(UserAttribute::new);
    attribute.setUserId(user.getUserId());
    attribute.setDef(def);
    attribute.setValue(value);
    attribute.setUpdatedAt(Instant.now());
    userValues.save(attribute);
    // El valor no va a la auditoría: es un dato personal.
    audit.record("SET_USER_ATTRIBUTE", "USER", user.getUserId(), appCode, def.getKey());
    return new AttributeView(def.getKey(), def.getType().name(), value);
  }

  /**
   * Pide el correo de recuperación de contraseña. Mismas reglas que el formulario público (correo
   * verificado, límites por hora); la respuesta no dice si se envió.
   */
  @Transactional
  public void requestPasswordRecovery(String appCode, String userId) {
    var user = linked(appCode, userId);
    recovery.enqueue(user.getUsername());
    audit.record("MACHINE_PASSWORD_RECOVERY", "USER", user.getUserId(), appCode, null);
  }

  public InvitationService.Summary invite(String clientId, String appCode, String email, String role) {
    return invitations.inviteAsClient(clientId, email, appCode, role);
  }

  public InvitationService.Summary invite(String clientId, String appCode, String email, String role,
      String username, String displayName) {
    return invitations.inviteAsClient(clientId, email, appCode, role, username, displayName);
  }

  public InvitationService.Summary invite(String clientId, String appCode, String email, String role,
      String username, String displayName, boolean allowExisting) {
    return invitations.inviteAsClient(clientId, email, appCode, role, username, displayName, allowExisting);
  }

  public List<InvitationService.Summary> pendingInvitations(String appCode) {
    return invitations.pendingForApp(appCode);
  }

  public void revokeInvitation(String appCode, String invitationId) {
    invitations.revokeAsClient(appCode, invitationId);
  }

  // === Grupos ===

  /**
   * Grupos que importan a la aplicación: los suyos y los que llevan roles o valores de atributos
   * de ella. Solo se ven los atributos de esta aplicación.
   */
  @Transactional(readOnly = true)
  public List<GroupView> listGroups(String appCode) {
    Long appId = app(appCode).getId();
    var all = groups.findAllByOrderBySlug();
    // Three queries in total, whatever the number of groups (P2.24).
    Map<Long, List<GroupAttribute>> valuesByGroup =
        groupValues.findForApp(appCode).stream()
            .collect(java.util.stream.Collectors.groupingBy(GroupAttribute::getGroupId));
    var withRoles = new java.util.HashSet<>(groups.findIdsGrantingRolesOf(appCode));
    var out = new ArrayList<GroupView>();
    for (UserGroup g : all) {
      boolean owned = appId.equals(g.getOwnerAppId());
      var values = valuesByGroup.getOrDefault(g.getId(), List.of());
      boolean related = owned || !values.isEmpty() || withRoles.contains(g.getId());
      if (related) out.add(view(g, owned, values));
    }
    return out;
  }

  @Transactional(readOnly = true)
  public GroupView group(String appCode, String slug) {
    Long appId = app(appCode).getId();
    var g =
        groups
            .findBySlug(slug == null ? "" : slug)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "group_not_found"));
    boolean owned = appId.equals(g.getOwnerAppId());
    var values = groupValues.findForGroupAndApp(g.getId(), appCode);
    boolean related =
        owned
            || !values.isEmpty()
            || g.getRoles().stream().anyMatch(r -> appCode.equals(r.getApp().getCode()));
    if (!related) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "group_not_found");
    return view(g, owned, values);
  }

  @Transactional(readOnly = true)
  public List<GroupMember> members(String appCode, String slug) {
    var g = owned(appCode, slug);
    var out = new ArrayList<GroupMember>();
    // Only people linked to the application: a person added to the group by a human
    // administrator but unknown to this application is not disclosed to it.
    for (User u : users.findAllById(g.getMembers()))
      if (links.isLinked(u.getUserId(), appCode))
        out.add(new GroupMember(u.getUserId(), u.getUsername(), u.getEmail()));
    out.sort(Comparator.comparing(GroupMember::username, String.CASE_INSENSITIVE_ORDER));
    return out;
  }

  /** Crea un grupo propiedad de la aplicación. El código no cambia nunca. */
  @Transactional
  public GroupView createGroup(String appCode, String slug, String name) {
    String cleanSlug = slug == null ? "" : slug.strip();
    if (!SLUG.matcher(cleanSlug).matches())
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_slug");
    if (groups.existsBySlug(cleanSlug))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "group_exists");
    Long ownerId = app(appCode).getId();
    if (groups.count() >= GroupService.MAX_GROUPS
        || groups.countByOwnerAppId(ownerId) >= MAX_GROUPS_PER_APP)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_groups");
    var g = new UserGroup();
    g.setSlug(cleanSlug);
    g.setName(name(name));
    g.setOwnerAppId(ownerId);
    g = groups.save(g);
    audit.record("CREATE_GROUP", "GROUP", cleanSlug, appCode, "owner=" + appCode);
    return view(g, true, List.of());
  }

  @Transactional
  public GroupView updateGroup(String appCode, String slug, String name, Boolean enabled) {
    var g = owned(appCode, slug);
    if (name != null) g.setName(name(name));
    if (enabled != null && enabled != g.isEnabled()) {
      g.setEnabled(enabled);
      audit.record(enabled ? "ENABLE_GROUP" : "DISABLE_GROUP", "GROUP", g.getSlug(), appCode, null);
    } else {
      audit.record("UPDATE_GROUP", "GROUP", g.getSlug(), appCode, null);
    }
    g = groups.save(g);
    return view(g, true, groupValues.findForGroupAndApp(g.getId(), appCode));
  }

  /** Valor de un atributo de la aplicación en un grupo suyo (vacío lo borra). Referencias, no secretos. */
  @Transactional
  public GroupView setGroupAttribute(String appCode, String slug, String key, String raw) {
    var g = owned(appCode, slug);
    var def = def(appCode, key);
    String value = raw == null ? "" : raw.strip();
    var existing = groupValues.findByGroupIdAndDef_Id(g.getId(), def.getId());
    if (value.isEmpty()) {
      existing.ifPresent(groupValues::delete);
      audit.record("CLEAR_GROUP_ATTRIBUTE", "GROUP", g.getSlug(), appCode, def.getKey());
    } else {
      var attribute = existing.orElseGet(GroupAttribute::new);
      attribute.setGroupId(g.getId());
      attribute.setDef(def);
      attribute.setValue(AttributeValues.validate(def.getType(), value));
      attribute.setUpdatedAt(Instant.now());
      groupValues.save(attribute);
      audit.record("SET_GROUP_ATTRIBUTE", "GROUP", g.getSlug(), appCode, def.getKey());
    }
    return view(g, true, groupValues.findForGroupAndApp(g.getId(), appCode));
  }

  @Transactional
  public void grantGroupRole(String appCode, String slug, String roleName) {
    var g = owned(appCode, slug);
    var role =
        roles
            .findByAppCodeAndName(appCode, roleName)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "role_not_found"));
    // A role would link to this application people a human administrator put in the group but
    // who are unknown to it: the machine client must not widen its own reach that way.
    if (g.getMembers().stream().anyMatch(id -> !links.isLinked(id, appCode)))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "group_has_unlinked_members");
    if (g.getRoles().add(role)) {
      groups.save(g);
      audit.record("ADD_GROUP_ROLE", "GROUP", g.getSlug(), appCode, roleName);
      events.publishGroupRoles(role.getApp(), g.getSlug());
    }
  }

  @Transactional
  public void revokeGroupRole(String appCode, String slug, String roleName) {
    var g = owned(appCode, slug);
    if (g.getRoles()
        .removeIf(r -> r.getApp().getCode().equals(appCode) && r.getName().equals(roleName))) {
      groups.save(g);
      audit.record("REMOVE_GROUP_ROLE", "GROUP", g.getSlug(), appCode, roleName);
      events.publishGroupRoles(app(appCode), g.getSlug());
    }
  }

  /**
   * Añade a una persona ya vinculada a la aplicación. Si un administrador dio al grupo roles de
   * otra aplicación, la máquina no puede añadir miembros: daría acceso fuera de su aplicación.
   */
  @Transactional
  public void addMember(String appCode, String slug, String userId) {
    var g = owned(appCode, slug);
    if (g.getRoles().stream().anyMatch(r -> !appCode.equals(r.getApp().getCode())))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "group_grants_foreign_roles");
    var user = linked(appCode, userId);
    if (g.getMembers().size() >= GroupService.MAX_MEMBERS && !g.getMembers().contains(user.getUserId()))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_members");
    if (g.getMembers().add(user.getUserId())) {
      groups.save(g);
      audit.record("ADD_GROUP_MEMBER", "GROUP", g.getSlug(), appCode, user.getUserId());
      events.publishMembershipChanged(g, user.getUserId());
    }
  }

  @Transactional
  public void removeMember(String appCode, String slug, String userId) {
    var g = owned(appCode, slug);
    // Same rule as addMember: removing someone would also take away another application's roles.
    if (g.getRoles().stream().anyMatch(r -> !appCode.equals(r.getApp().getCode())))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "group_grants_foreign_roles");
    if (g.getMembers().remove(userId)) {
      g.getAdmins().remove(userId);
      groups.save(g);
      audit.record("REMOVE_GROUP_MEMBER", "GROUP", g.getSlug(), appCode, userId);
      events.publishMembershipChanged(g, userId);
    }
  }

  // === Utilidades ===

  private User linked(String appCode, String userId) {
    if (userId == null || userId.isBlank() || userId.length() > 64 || !links.isLinked(userId, appCode))
      throw notFound();
    return users.findById(userId).orElseThrow(MachineAdminService::notFound);
  }

  /** Un grupo ajeno y uno inexistente dan el mismo 404: no se revela nada de otras aplicaciones. */
  private UserGroup owned(String appCode, String slug) {
    Long appId = app(appCode).getId();
    return groups
        .findBySlug(slug == null ? "" : slug)
        .filter(g -> appId.equals(g.getOwnerAppId()))
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "group_not_found"));
  }

  private App app(String appCode) {
    return apps.findByCode(appCode)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
  }

  private AttributeDef def(String appCode, String key) {
    return defs.findByApp_CodeOrderByKey(appCode).stream()
        .filter(d -> d.getKey().equals(key))
        .findFirst()
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "attribute_not_found"));
  }

  private static GroupView view(UserGroup g, boolean owned, List<GroupAttribute> values) {
    Map<String, Object> attributes = new LinkedHashMap<>();
    values.stream()
        .sorted(Comparator.comparing(v -> v.getDef().getKey()))
        .forEach(v -> attributes.put(v.getDef().getKey(), AttributeClaims.typed(v.getDef().getType(), v.getValue())));
    return new GroupView(g.getSlug(), g.getName(), g.isEnabled(), owned, attributes);
  }

  private static String name(String name) {
    String clean = name == null ? "" : name.strip();
    if (clean.isEmpty() || clean.length() > 80 || clean.chars().anyMatch(Character::isISOControl))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_name");
    return clean;
  }

  private static ResponseStatusException notFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado en la aplicación");
  }
}
