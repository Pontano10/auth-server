package es.construk.authserver.service;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.data.response.ProvisionUserDetailsResponse;
import es.construk.authserver.data.response.ProvisionUserResponse;
import es.construk.authserver.data.response.ProvisionUserSummaryResponse;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.TemporaryPasswordSupport;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class ProvisioningService {

  private final UserRepository userRepository;
  private final RoleRepository roleRepository;
  private final UserRoleRepository userRoleRepository;
  private final UserGroupRepository userGroupRepository;
  private final es.construk.authserver.jpa.repository.UserAppBlockRepository appBlocks;
  private final PasswordEncoder passwordEncoder;
  private final PasswordStrengthService passwordStrengthService;
  private final PasswordHistoryService passwordHistoryService;
  private final AuthorizationRevocationService credentialRevocationService;
  private final UserLifecycleEvents lifecycleEvents;

  @Transactional
  public ProvisionUserResponse provisionUser(String appCode, ProvisionUserRequest req) {
    if (req.username() == null || req.username().isBlank()) {
      throw new IllegalArgumentException("username is required");
    }
    // Crear o recuperar usuario
    User user = findOrCreateUser(appCode, req);

    // Roles solicitados (reemplaza roles actuales por los provistos)
    Set<String> roleNames = new HashSet<>();
    if (req.roles() != null) {
      roleNames.addAll(req.roles().stream().filter(r -> r != null && !r.isBlank()).toList());
    }

    List<Role> roles =
        roleNames.isEmpty()
            ? List.of()
            : roleNames.stream()
                .map(
                    rn ->
                        roleRepository
                            .findByAppCodeAndName(appCode, rn)
                            .orElseThrow(
                                () ->
                                    new IllegalArgumentException(
                                        "Rol no existe para app " + appCode + ": " + rn)))
                .toList();

    // eliminar roles de esta app que no estén en la nueva lista
    var current = userRoleRepository.findByIdUserId(user.getUserId());
    boolean rolesChanged = false;
    for (UserRole ur : current) {
      if (ur.getRole().getApp().getCode().equals(appCode)
          && !roleNames.contains(ur.getRole().getName())) {
        userRoleRepository.delete(ur);
        rolesChanged = true;
      }
    }
    // Asignar roles faltantes
    for (Role role : roles) {
      boolean exists = current.stream().anyMatch(ur -> ur.getRole().getId().equals(role.getId()));
      if (exists) continue;

      UserRole ur = new UserRole();
      ur.setId(new UserRoleId(user.getUserId(), role.getId()));
      ur.setUser(user);
      ur.setRole(role);
      userRoleRepository.save(ur);
      rolesChanged = true;
    }
    if (rolesChanged) lifecycleEvents.publishRolesChanged(user.getUserId(), appCode);

    // Refrescar lista de roles del usuario
    List<UserRole> currentRoles = userRoleRepository.findByIdUserId(user.getUserId());
    List<String> roleNamesAssigned =
        currentRoles.stream()
            .filter(ur -> appCode.equals(ur.getRole().getApp().getCode()))
            .map(ur -> ur.getRole().getName())
            .toList();

    return new ProvisionUserResponse(
        user.getUserId(), user.getUsername(), user.getEmail(), roleNamesAssigned);
  }

  @Transactional(readOnly = true)
  public List<String> listRoleNames(String appCode) {
    return roleRepository.findByAppCode(appCode, Sort.by("name")).stream()
        .map(Role::getName)
        .toList();
  }

  @Transactional(readOnly = true)
  public List<ProvisionUserSummaryResponse> listUsers(String appCode) {
    var blocked = appBlocks.findUserIdsByAppCode(appCode);
    return userRepository.findByAppCode(appCode).stream()
        .map(
            u -> {
              List<String> roles = rolesForApp(u, appCode);
              return new ProvisionUserSummaryResponse(
                  u.getUserId(),
                  u.getUsername(),
                  u.getEmail(),
                  u.isEnabled(),
                  u.isRequireMfa(),
                  u.getMfaMethod(),
                  roles,
                  blocked.contains(u.getUserId()));
            })
        .sorted(
            Comparator.comparing(
                ProvisionUserSummaryResponse::username, String.CASE_INSENSITIVE_ORDER))
        .toList();
  }

  @Transactional(readOnly = true)
  public ProvisionUserDetailsResponse getUser(String appCode, String userId) {
    User user =
        userRepository
            .findById(userId)
            .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado"));
    var roles =
        userRoleRepository.findByIdUserId(userId).stream()
            .filter(ur -> ur.getRole().getApp().getCode().equals(appCode))
            .map(ur -> ur.getRole().getName())
            .toList();
    if (roles.isEmpty())
      throw new ResponseStatusException(
          HttpStatus.NOT_FOUND, "Usuario no encontrado en la aplicación");
    return new ProvisionUserDetailsResponse(
        user.getUserId(),
        user.getUsername(),
        user.getEmail(),
        user.isRequireMfa(),
        user.getMfaMethod(),
        roles,
        user.isEnabled(),
        appBlocks.findUserIdsByAppCode(appCode).contains(user.getUserId()));
  }

  private User findOrCreateUser(String appCode, ProvisionUserRequest req) {
    User existing = resolveExistingUser(req);
    if (existing != null) {
      existing =
          userRepository
              .findByUserIdForUpdate(existing.getUserId())
              .orElseThrow(
                  () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));
      var directRoles = userRoleRepository.findByIdUserId(existing.getUserId());
      var inheritedRoles =
          Optional.ofNullable(userGroupRepository.findInheritedRoles(existing.getUserId()))
              .orElseGet(List::of);
      boolean belongsToApp =
          directRoles.stream().anyMatch(ur -> appCode.equals(ur.getRole().getApp().getCode()))
              || inheritedRoles.stream().anyMatch(role -> appCode.equals(role.getApp().getCode()));
      boolean otherApp =
          directRoles.stream().anyMatch(ur -> !appCode.equals(ur.getRole().getApp().getCode()))
              || inheritedRoles.stream().anyMatch(role -> !appCode.equals(role.getApp().getCode()));
      var auth = SecurityContextHolder.getContext().getAuthentication();
      boolean superadmin =
          auth != null
              && auth.getAuthorities().stream()
                  .anyMatch(a -> "ROLE_GLOBAL_superadmin".equals(a.getAuthority()));
      if ((!belongsToApp || otherApp) && !superadmin)
        throw new ResponseStatusException(
            HttpStatus.FORBIDDEN,
            "La identidad no pertenece exclusivamente a esta aplicación; requiere superadmin");
      applyUserChanges(existing, req);
      return userRepository.save(existing);
    }

    User u = new User();
    // user_id es generado por Hibernate (UUID). No usar "sub" en altas nuevas:
    // con id no nulo, Spring Data ejecuta merge y puede fallar con StaleObjectStateException.
    u.setUsername(machineUsername(req.username()));
    u.setEmail(req.email());
    u.setEnabled(true);
    u.setRequireMfa(Boolean.TRUE.equals(req.requireMfa()));
    u.setMfaMethod(req.mfaMethod());
    String rawPwd =
        (req.tempPassword() != null && !req.tempPassword().isBlank())
            ? req.tempPassword()
            : passwordStrengthService.generate();
    passwordStrengthService.validateOrThrow(rawPwd);
    String hash = passwordEncoder.encode(rawPwd);
    u.setPasswordHash(hash);
    boolean temporaryPassword = req.tempPassword() != null && !req.tempPassword().isBlank();
    u.setPasswordChangedAt(TemporaryPasswordSupport.changedAtFor(temporaryPassword));
    User saved = userRepository.save(u);
    passwordHistoryService.record(saved.getUserId(), hash);
    return saved;
  }

  private User resolveExistingUser(ProvisionUserRequest req) {
    String sub = trimToNull(req.sub());
    if (sub != null) {
      Optional<User> bySub = userRepository.findById(sub);
      if (bySub.isPresent()) {
        return bySub.get();
      }
    }
    return userRepository.findByUsername(req.username()).orElse(null);
  }

  private void applyUserChanges(User user, ProvisionUserRequest req) {
    String username = req.username();
    if (!username.equals(user.getUsername()))
      username = machineUsername(username);
    user.setUsername(username);
    if (req.email() != null && (user.getEmail() == null
        || !req.email().trim().equalsIgnoreCase(user.getEmail()))) {
      throw new ResponseStatusException(
          HttpStatus.CONFLICT,
          "Cambiar el correo requiere autenticación reciente mediante la API de identidad");
    }
    IdentityFactorChanges.requireUnchanged(user, req.requireMfa(), req.mfaMethod());
    if (req.tempPassword() != null && !req.tempPassword().isBlank()) {
      passwordStrengthService.validateOrThrow(req.tempPassword());
      String hash = passwordEncoder.encode(req.tempPassword());
      user.setPasswordHash(hash);
      user.setPasswordChangedAt(TemporaryPasswordSupport.changedAtFor(true));
      passwordHistoryService.record(user.getUserId(), hash);
      credentialRevocationService.revokeForUser(user.getUserId());
    }
  }

  private static String trimToNull(String value) {
    if (value == null) return null;
    String trimmed = value.trim();
    return trimmed.isBlank() ? null : trimmed;
  }

  private List<String> rolesForApp(User user, String appCode) {
    return user.getRoles().stream()
        .filter(ur -> ur.getRole().getApp().getCode().equals(appCode))
        .map(ur -> ur.getRole().getName())
        .sorted()
        .toList();
  }

  /** The machine API answers with stable codes: a name outside the pattern is {@code invalid_username}. */
  private static String machineUsername(String value) {
    if (!es.construk.authserver.security.UsernamePolicy.valid(value == null ? "" : value.strip()))
      throw new org.springframework.web.server.ResponseStatusException(
          org.springframework.http.HttpStatus.BAD_REQUEST, "invalid_username");
    return value.strip();
  }
}
