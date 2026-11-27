package es.construk.authserver.service;

import es.construk.authserver.data.request.AdminUserCreateRequest;
import es.construk.authserver.data.request.AdminUserUpdateRequest;
import es.construk.authserver.data.request.UserRolesUpdateRequest;
import es.construk.authserver.data.response.AdminUserDetailsResponse;
import es.construk.authserver.data.response.AppRolesResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.TemporaryPasswordSupport;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminUsersService {

  private final UserRepository userRepository;
  private final UserRoleRepository userRoleRepository;
  private final RoleRepository roleRepository;
  private final UserAppStateRepository userAppStateRepository;
  private final PasswordEncoder passwordEncoder;
  private final PasswordStrengthService passwordStrengthService;
  private final PasswordHistoryService passwordHistoryService;
  private final AuditLogService auditLogService;
  private final AppManagementAccessService appManagementAccessService;
  private final AuthorizationRevocationService credentialRevocationService;
  private final EmailIdentityService emailIdentity;
  private final PrivilegeChangeNotice privilegeNotice;

  @Transactional(readOnly = true)
  public List<UserProfileResponse> listUsers() {
    return userRepository.findAll(Sort.by("username")).stream().map(this::toProfile).toList();
  }

  @Transactional(readOnly = true)
  public PagedResponse<UserProfileResponse> listUsersPage(String q, int page, int size) {
    int safePage = Math.max(0, page);
    int safeSize = Math.min(Math.max(1, size), 200);

    var pageable = PageRequest.of(safePage, safeSize, Sort.by("username"));
    var result = userRepository.search(q == null ? "" : q.trim(), pageable);
    var items = result.getContent().stream().map(this::toProfile).toList();
    return new PagedResponse<>(items, result.getTotalElements(), safePage, safeSize);
  }

  @Transactional(readOnly = true)
  public AdminUserDetailsResponse getUserDetails(String userId) {
    User user = findUser(userId);
    return new AdminUserDetailsResponse(
        toProfile(user),
        rolesByUser(userId),
        userAppStateRepository.findByUserIdWithAppCode(userId));
  }

  @Transactional
  public UserProfileResponse createUser(AdminUserCreateRequest req) {
    String username = es.construk.authserver.security.UsernamePolicy.require(req.username());
    if (userRepository.findByUsername(username).isPresent()) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "El username ya existe");
    }

    String email = trimToNull(req.email());
    if (email != null && userRepository.findByEmail(email).isPresent()) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "El email ya existe");
    }

    User user = new User();
    if (req.userId() != null && !req.userId().isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "userId se genera automáticamente");
    }
    user.setUsername(username);
    user.setEmail(email);
    user.setEnabled(true);
    user.setRequireMfa(Boolean.TRUE.equals(req.requireMfa()));
    user.setMfaMethod(trimToNull(req.mfaMethod()));

    String rawPwd =
        (req.tempPassword() != null && !req.tempPassword().isBlank())
            ? req.tempPassword()
            : passwordStrengthService.generate();
    passwordStrengthService.validateOrThrow(rawPwd);
    String hash = passwordEncoder.encode(rawPwd);
    user.setPasswordHash(hash);
    boolean temporaryPassword = req.tempPassword() != null && !req.tempPassword().isBlank();
    user.setPasswordChangedAt(TemporaryPasswordSupport.changedAtFor(temporaryPassword));

    User saved = userRepository.save(user);
    passwordHistoryService.record(saved.getUserId(), hash);
    auditLogService.record("CREATE_USER", "USER", saved.getUserId(), null, saved.getUsername());
    return toProfile(saved);
  }

  @Transactional
  public UserProfileResponse updateUser(String userId, AdminUserUpdateRequest req) {
    User user =
        userRepository
            .findByUserIdForUpdate(userId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));

    if (req.username() != null && !req.username().equals(user.getUsername())) {
      String username = es.construk.authserver.security.UsernamePolicy.require(req.username());
      if (!username.equals(user.getUsername())) {
        es.construk.authserver.security.UsernamePolicy.require(username);
        Optional<User> existing = userRepository.findByUsername(username);
        if (existing.isPresent() && !existing.get().getUserId().equals(user.getUserId())) {
          throw new ResponseStatusException(HttpStatus.CONFLICT, "El username ya existe");
        }
        user.setUsername(username);
      }
    }

    if (req.email() != null) emailIdentity.changeLocked(user, trimToNull(req.email()));

    IdentityFactorChanges.requireUnchanged(user, req.requireMfa(), req.mfaMethod());
    if (req.tempPassword() != null && !req.tempPassword().isBlank()) {
      passwordStrengthService.validateOrThrow(req.tempPassword());
      String hash = passwordEncoder.encode(req.tempPassword());
      user.setPasswordHash(hash);
      user.setPasswordChangedAt(TemporaryPasswordSupport.changedAtFor(true));
      passwordHistoryService.record(user.getUserId(), hash);
      credentialRevocationService.revokeForUser(user.getUserId());
    }

    User saved = userRepository.save(user);
    auditLogService.record("UPDATE_USER", "USER", saved.getUserId(), null, null);
    return toProfile(saved);
  }

  @Transactional
  public AppRolesResponse setUserRoles(String appCode, String userId, UserRolesUpdateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    User user = findUser(userId);

    LinkedHashSet<String> requested = new LinkedHashSet<>();
    for (String raw : safeList(req.roles())) {
      if (raw == null) continue;
      String trimmed = raw.trim();
      if (!trimmed.isBlank()) {
        requested.add(trimmed);
      }
    }

    List<Role> desiredRoles =
        requested.stream()
            .map(
                rn ->
                    roleRepository
                        .findByAppCodeAndName(appCode, rn)
                        .orElseThrow(
                            () ->
                                new ResponseStatusException(
                                    HttpStatus.NOT_FOUND,
                                    "Rol no existe para app " + appCode + ": " + rn)))
            .toList();

    boolean wasPrivileged = privilegeNotice.wasPrivileged(userId);
    List<UserRole> current = userRoleRepository.findByIdUserId(userId);

    Set<String> requestedNames = new HashSet<>(requested);
    for (UserRole ur : current) {
      if (ur.getRole().getApp().getCode().equals(appCode)
          && !requestedNames.contains(ur.getRole().getName())) {
        userRoleRepository.delete(ur);
      }
    }

    for (Role role : desiredRoles) {
      boolean exists = current.stream().anyMatch(ur -> ur.getRole().getId().equals(role.getId()));
      if (exists) continue;

      UserRole ur = new UserRole();
      ur.setId(new UserRoleId(userId, role.getId()));
      ur.setUser(user);
      ur.setRole(role);
      userRoleRepository.save(ur);
    }

    List<String> assigned =
        userRoleRepository.findByIdUserId(userId).stream()
            .filter(ur -> ur.getRole().getApp().getCode().equals(appCode))
            .map(ur -> ur.getRole().getName())
            .sorted()
            .toList();

    privilegeNotice.notifyIfChanged(userId, wasPrivileged);
    auditLogService.record(
        "UPDATE_USER_ROLES", "USER", userId, appCode, String.join(",", assigned));
    return new AppRolesResponse(appCode, assigned);
  }

  @Transactional(readOnly = true)
  private List<AppRolesResponse> rolesByUser(String userId) {
    var roles = userRoleRepository.findByIdUserId(userId);
    Map<String, List<String>> byApp = new LinkedHashMap<>();
    roles.forEach(
        ur -> {
          String appCode = ur.getRole().getApp().getCode();
          byApp
              .computeIfAbsent(appCode, k -> new java.util.ArrayList<>())
              .add(ur.getRole().getName());
        });
    return byApp.entrySet().stream()
        .map(
            e -> {
              e.getValue().sort(Comparator.naturalOrder());
              return new AppRolesResponse(e.getKey(), e.getValue());
            })
        .toList();
  }

  private User findUser(String userId) {
    return userRepository
        .findById(userId)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));
  }

  private UserProfileResponse toProfile(User u) {
    return UserProfileResponse.from(u);
  }

  private static <T> List<T> safeList(List<T> list) {
    return list == null ? List.of() : list;
  }

  private static String trimRequired(String value, String message) {
    if (value == null) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
    String t = value.trim();
    if (t.isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
    return t;
  }

  private static String trimToNull(String value) {
    if (value == null) return null;
    String t = value.trim();
    return t.isBlank() ? null : t;
  }
}
