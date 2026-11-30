package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.GroupAttribute;
import es.construk.authserver.jpa.entity.UserGroup;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.GroupAttributeRepository;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Groups of users. Who may do what:
 *
 * <ul>
 *   <li>superadmin: create, rename, disable, delete, name group administrators, everything below;
 *   <li>group administrator (also an {@code admin}): add and remove members of their group;
 *   <li>app administrator: set the group's attribute values and the roles of their app, because a
 *       client app trusts both.
 * </ul>
 *
 * Groups never grant GLOBAL roles: administration of this server stays personal.
 */
@Service
@RequiredArgsConstructor
public class GroupService {
  public static final int MAX_GROUPS = 500;
  public static final int MAX_MEMBERS = 5000;
  private static final Pattern SLUG = Pattern.compile("^[a-z][a-z0-9_-]{1,39}$");

  public record Summary(Long id, String slug, String name, boolean enabled, int members) {}

  public record Member(String userId, String username, String email, boolean groupAdmin) {}

  public record RoleRef(String appCode, String name) {}

  public record AttributeValue(
      Long defId, String appCode, String key, String label, String type, String value) {}

  public record Detail(
      Long id,
      String slug,
      String name,
      boolean enabled,
      List<Member> members,
      List<RoleRef> roles,
      List<AttributeValue> attributes,
      String ownerApp) {}

  private final UserGroupRepository groups;
  private final GroupAttributeRepository values;
  private final AttributeDefRepository defs;
  private final RoleRepository roles;
  private final UserRepository users;
  private final AppManagementAccessService access;
  private final AuditLogService audit;
  private final UserLifecycleEvents events;

  @org.springframework.beans.factory.annotation.Autowired
  private es.construk.authserver.jpa.repository.AppRepository apps;

  /** Superadmin sees every group; a group administrator, only theirs. */
  @Transactional(readOnly = true)
  public List<Summary> list() {
    var auth = auth();
    boolean all = access.isSuperadmin(auth);
    String me = access.currentUserId(auth);
    // Counted in the database: listing groups never loads their members (P2.24).
    java.util.Map<Long, Integer> members = new java.util.HashMap<>();
    for (Object[] row : groups.memberCounts())
      members.put((Long) row[0], ((Number) row[1]).intValue());
    return groups.findAllByOrderBySlug().stream()
        .filter(g -> all || (me != null && g.getAdmins().contains(me)))
        .map(
            g ->
                new Summary(
                    g.getId(), g.getSlug(), g.getName(), g.isEnabled(), members.getOrDefault(g.getId(), 0)))
        .toList();
  }

  @Transactional(readOnly = true)
  public Detail detail(Long id) {
    var g = find(id);
    requireSuperadminOrGroupAdmin(g);
    return toDetail(g);
  }

  @Transactional
  public Detail create(String slug, String name) {
    requireSuperadmin();
    String cleanSlug = slug == null ? "" : slug.strip();
    if (!SLUG.matcher(cleanSlug).matches()) throw bad("slug");
    if (groups.existsBySlug(cleanSlug))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "group_exists");
    if (groups.count() >= MAX_GROUPS)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_groups");
    var g = new UserGroup();
    g.setSlug(cleanSlug);
    g.setName(name(name));
    g = groups.save(g);
    audit.record("CREATE_GROUP", "GROUP", cleanSlug, null, null);
    return toDetail(g);
  }

  /** The slug never changes: client apps key their data on it. */
  @Transactional
  public Detail update(Long id, String name, Boolean enabled) {
    requireSuperadmin();
    var g = find(id);
    if (name != null) g.setName(name(name));
    if (enabled != null && enabled != g.isEnabled()) {
      g.setEnabled(enabled);
      audit.record(enabled ? "ENABLE_GROUP" : "DISABLE_GROUP", "GROUP", g.getSlug(), null, null);
    } else {
      audit.record("UPDATE_GROUP", "GROUP", g.getSlug(), null, null);
    }
    return toDetail(groups.save(g));
  }

  @Transactional
  public void delete(Long id) {
    requireSuperadmin();
    var g = find(id);
    values.deleteByGroupId(id);
    groups.delete(g);
    audit.record("DELETE_GROUP", "GROUP", g.getSlug(), null, null);
  }

  /**
   * Adding a member grants the group's roles. A group administrator who is not a superadmin may
   * only do it when they also manage every app those roles belong to: otherwise they would hand
   * out access to areas they do not administer. Removing members only takes access away, so it
   * keeps the plain group-administrator check.
   */
  @Transactional
  public Detail addMember(Long id, String username) {
    var g = find(id);
    requireSuperadminOrGroupAdmin(g);
    if (!access.isSuperadmin(auth())
        && g.getRoles().stream().anyMatch(r -> !canManage(r.getApp().getCode())))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "group_grants_foreign_roles");
    var user = userByName(username);
    if (g.getMembers().size() >= MAX_MEMBERS && !g.getMembers().contains(user.getUserId()))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_members");
    if (g.getMembers().add(user.getUserId())) {
      audit.record("ADD_GROUP_MEMBER", "GROUP", g.getSlug(), null, user.getUserId());
      events.publishMembershipChanged(g, user.getUserId());
    }
    return toDetail(groups.save(g));
  }

  @Transactional
  public Detail removeMember(Long id, String userId) {
    var g = find(id);
    requireSuperadminOrGroupAdmin(g);
    if (g.getMembers().remove(userId)) {
      g.getAdmins().remove(userId);
      audit.record("REMOVE_GROUP_MEMBER", "GROUP", g.getSlug(), null, userId);
      events.publishMembershipChanged(g, userId);
    }
    return toDetail(groups.save(g));
  }

  /** Only a superadmin names group administrators, and they must already be members. */
  @Transactional
  public Detail setGroupAdmin(Long id, String userId, boolean admin) {
    requireSuperadmin();
    var g = find(id);
    if (admin) {
      if (!g.getMembers().contains(userId)) throw bad("not_a_member");
      g.getAdmins().add(userId);
    } else {
      g.getAdmins().remove(userId);
    }
    audit.record(admin ? "ADD_GROUP_ADMIN" : "REMOVE_GROUP_ADMIN", "GROUP", g.getSlug(), null, userId);
    return toDetail(groups.save(g));
  }

  /**
   * P2.23: names the app whose machine client may manage this group (members, its roles and its
   * attributes), or none. Superadmin only: it hands group management to an app.
   */
  @Transactional
  public Detail setOwner(Long id, String appCode) {
    requireSuperadmin();
    var g = find(id);
    Long ownerId = null;
    String code = appCode == null || appCode.isBlank() ? null : appCode.strip();
    if (code != null) {
      if ("GLOBAL".equals(code)) throw bad("owner");
      ownerId =
          apps.findByCode(code)
              .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"))
              .getId();
    }
    if (!java.util.Objects.equals(ownerId, g.getOwnerAppId())) {
      g.setOwnerAppId(ownerId);
      groups.save(g);
      audit.record("SET_GROUP_OWNER", "GROUP", g.getSlug(), code, null);
    }
    return toDetail(g);
  }

  private String ownerCode(UserGroup g) {
    if (g.getOwnerAppId() == null || apps == null) return null;
    return apps.findById(g.getOwnerAppId()).map(es.construk.authserver.jpa.entity.App::getCode).orElse(null);
  }

  @Transactional
  public Detail addRole(Long id, String appCode, String roleName) {
    var g = find(id);
    access.requireCanManageApp(appCode);
    if ("GLOBAL".equals(appCode)) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "global_role_not_allowed");
    var role =
        roles
            .findByAppCodeAndName(appCode, roleName)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Rol no encontrado"));
    if (g.getRoles().add(role)) {
      audit.record("ADD_GROUP_ROLE", "GROUP", g.getSlug(), appCode, roleName);
      events.publishGroupRoles(role.getApp(), g.getSlug());
    }
    return toMutationDetail(groups.save(g));
  }

  @Transactional
  public Detail removeRole(Long id, String appCode, String roleName) {
    var g = find(id);
    access.requireCanManageApp(appCode);
    var removed =
        g.getRoles().stream()
            .filter(r -> r.getApp().getCode().equals(appCode) && r.getName().equals(roleName))
            .findFirst();
    if (removed.isPresent() && g.getRoles().remove(removed.get())) {
      audit.record("REMOVE_GROUP_ROLE", "GROUP", g.getSlug(), appCode, roleName);
      events.publishGroupRoles(removed.get().getApp(), g.getSlug());
    }
    return toMutationDetail(groups.save(g));
  }

  /** Sets (or, with an empty value, clears) the group's value for one attribute of an app. */
  @Transactional
  public Detail setAttribute(Long id, Long defId, String raw) {
    var g = find(id);
    var def =
        defs.findById(defId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "attribute_not_found"));
    String code = def.getApp().getCode();
    access.requireCanManageApp(code);
    String value = raw == null ? "" : raw.strip();
    var existing = values.findByGroupIdAndDef_Id(id, defId);
    if (value.isEmpty()) {
      existing.ifPresent(values::delete);
      audit.record("CLEAR_GROUP_ATTRIBUTE", "GROUP", g.getSlug(), code, def.getKey());
    } else {
      var attribute = existing.orElseGet(GroupAttribute::new);
      attribute.setGroupId(id);
      attribute.setDef(def);
      attribute.setValue(AttributeValues.validate(def.getType(), value));
      attribute.setUpdatedAt(Instant.now());
      values.save(attribute);
      // The value stays out of the audit log, like user attributes.
      audit.record("SET_GROUP_ATTRIBUTE", "GROUP", g.getSlug(), code, def.getKey());
    }
    return toMutationDetail(g);
  }

  /** Every group without members, for the configuration export. Superadmin only. */
  @Transactional(readOnly = true)
  public List<es.construk.authserver.data.config.ConfigDocument.GroupConfig> exportConfig() {
    requireSuperadmin();
    var result = new ArrayList<es.construk.authserver.data.config.ConfigDocument.GroupConfig>();
    var valuesByGroup =
        values.findAllWithDefinitions().stream()
            .collect(java.util.stream.Collectors.groupingBy(v -> v.getGroupId()));
    for (var g : groups.findAllByOrderBySlug()) {
      var roleNames =
          g.getRoles().stream().map(r -> r.getApp().getCode() + "/" + r.getName()).sorted().toList();
      var attributes = new java.util.TreeMap<String, String>();
      for (var v : valuesByGroup.getOrDefault(g.getId(), List.of()))
        attributes.put(v.getDef().getApp().getCode() + "/" + v.getDef().getKey(), v.getValue());
      result.add(
          new es.construk.authserver.data.config.ConfigDocument.GroupConfig(
              g.getSlug(), g.getName(), g.isEnabled(), roleNames, attributes, ownerCode(g)));
    }
    return result;
  }

  /**
   * Creates or updates one group from a configuration document. Members are never touched, and
   * roles or attributes missing from the document are kept. Returns CREAR, ACTUALIZAR or
   * SIN_CAMBIOS.
   */
  @Transactional
  public String importConfig(es.construk.authserver.data.config.ConfigDocument.GroupConfig doc) {
    requireSuperadmin();
    if (doc == null || doc.slug() == null) throw bad("slug");
    String slug = doc.slug().strip();
    var existing = groups.findBySlug(slug);
    boolean changed = false;
    Long id;
    if (existing.isEmpty()) {
      id = create(slug, doc.name()).id();
      changed = true;
    } else {
      id = existing.get().getId();
    }
    var g = find(id);
    String name = doc.name() == null ? "" : doc.name().strip();
    if (!name.equals(g.getName()) || doc.enabled() != g.isEnabled()) {
      if (existing.isPresent()) changed = true;
      update(id, name, doc.enabled());
    }
    // Absent owner means "leave as it is" (exports before P2.23 have none).
    if (doc.ownerApp() != null
        && !java.util.Objects.equals(doc.ownerApp().isBlank() ? null : doc.ownerApp().strip(), ownerCode(g))) {
      setOwner(id, doc.ownerApp());
      changed = true;
    }
    // Absent lists keep what the group has (a hand-written document may leave them out).
    for (String ref : doc.roles() == null ? List.<String>of() : doc.roles()) {
      int slash = ref == null ? -1 : ref.indexOf('/');
      if (slash <= 0) throw bad("role");
      String app = ref.substring(0, slash);
      String role = ref.substring(slash + 1);
      boolean has =
          find(id).getRoles().stream()
              .anyMatch(r -> r.getApp().getCode().equals(app) && r.getName().equals(role));
      if (!has) {
        addRole(id, app, role);
        changed = true;
      }
    }
    for (var entry :
        new java.util.TreeMap<>(doc.attributes() == null ? java.util.Map.<String, String>of() : doc.attributes())
            .entrySet()) {
      int slash = entry.getKey().indexOf('/');
      if (slash <= 0) throw bad("attribute");
      String app = entry.getKey().substring(0, slash);
      String key = entry.getKey().substring(slash + 1);
      var def =
          defs.findByApp_CodeOrderByKey(app).stream()
              .filter(d -> d.getKey().equals(key))
              .findFirst()
              .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "attribute_not_found"));
      String current =
          values.findByGroupIdAndDef_Id(id, def.getId()).map(GroupAttribute::getValue).orElse(null);
      String wanted = entry.getValue() == null ? "" : entry.getValue().strip();
      if (!wanted.isEmpty() && !java.util.Objects.equals(current, AttributeValues.validate(def.getType(), wanted))) {
        setAttribute(id, def.getId(), wanted);
        changed = true;
      }
    }
    return existing.isEmpty() ? "CREAR" : changed ? "ACTUALIZAR" : "SIN_CAMBIOS";
  }

  private Detail toDetail(UserGroup g) {
    return toDetail(g, true);
  }

  private Detail toMutationDetail(UserGroup g) {
    return toDetail(g, canViewGroupDetails(g));
  }

  private Detail toDetail(UserGroup g, boolean includeGroupDetails) {
    var members = new ArrayList<Member>();
    if (includeGroupDetails) {
      for (String userId : g.getMembers()) {
        var u = users.findById(userId).orElse(null);
        if (u != null)
          members.add(new Member(userId, u.getUsername(), u.getEmail(), g.getAdmins().contains(userId)));
      }
      members.sort(Comparator.comparing(Member::username));
    }
    var roleRefs =
        g.getRoles().stream()
            .filter(r -> includeGroupDetails || canManage(r.getApp().getCode()))
            .map(r -> new RoleRef(r.getApp().getCode(), r.getName()))
            .sorted(Comparator.comparing(RoleRef::appCode).thenComparing(RoleRef::name))
            .toList();
    var current = values.findAllForGroup(g.getId());
    var attributes = new ArrayList<AttributeValue>();
    for (var def : defs.findAll()) {
      String code = def.getApp().getCode();
      if (!canManage(code)) continue;
      String value =
          current.stream()
              .filter(v -> v.getDef().getId().equals(def.getId()))
              .map(GroupAttribute::getValue)
              .findFirst()
              .orElse(null);
      attributes.add(
          new AttributeValue(def.getId(), code, def.getKey(), def.getLabel(), def.getType().name(), value));
    }
    attributes.sort(Comparator.comparing(AttributeValue::appCode).thenComparing(AttributeValue::key));
    return new Detail(
        g.getId(), g.getSlug(), g.getName(), g.isEnabled(), members, roleRefs, attributes,
        ownerCode(g));
  }

  private boolean canManage(String appCode) {
    try {
      access.requireCanManageApp(appCode);
      return true;
    } catch (ResponseStatusException e) {
      return false;
    }
  }

  private UserGroup find(Long id) {
    return groups
        .findById(id)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "group_not_found"));
  }

  private es.construk.authserver.jpa.entity.User userByName(String username) {
    String clean = username == null ? "" : username.strip();
    return users
        .findByUsername(clean)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));
  }

  private void requireSuperadmin() {
    if (!access.isSuperadmin(auth()))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado");
  }

  private void requireSuperadminOrGroupAdmin(UserGroup g) {
    if (!canViewGroupDetails(g))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado");
  }

  private boolean canViewGroupDetails(UserGroup g) {
    var auth = auth();
    if (access.isSuperadmin(auth)) return true;
    String me = access.currentUserId(auth);
    return access.isAdmin(auth) && me != null && g.getAdmins().contains(me);
  }

  private static Authentication auth() {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "No autenticado");
    return auth;
  }

  private static String name(String name) {
    String clean = name == null ? "" : name.strip();
    if (clean.isEmpty() || clean.length() > 80 || clean.chars().anyMatch(Character::isISOControl))
      throw bad("name");
    return clean;
  }

  private static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_" + field);
  }
}
