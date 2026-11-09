package es.construk.authserver.service;

import es.construk.authserver.data.request.AppAdminUsersUpdateRequest;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.AppAdminUser;
import es.construk.authserver.jpa.entity.AppAdminUserId;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminAppAdminService {

  private static final String GLOBAL_APP_CODE = "GLOBAL";
  private static final String GLOBAL_ADMIN_ROLE = "admin";

  private final AppRepository appRepository;
  private final UserRepository userRepository;
  private final UserRoleRepository userRoleRepository;
  private final AppAdminUserRepository appAdminUserRepository;
  private final AuditLogService auditLogService;
  private final PrivilegeChangeNotice privilegeNotice;

  @Transactional(readOnly = true)
  public List<UserProfileResponse> listAppAdminUsers(String appCode) {
    App app = findApp(appCode);
    return appAdminUserRepository.findByAppCodeWithUser(app.getCode()).stream()
        .map(aa -> toProfile(aa.getUser()))
        .toList();
  }

  @Transactional
  public List<UserProfileResponse> setAppAdminUsers(
      String appCode, AppAdminUsersUpdateRequest req) {
    App app = findApp(appCode);

    LinkedHashSet<String> requested = new LinkedHashSet<>();
    for (String raw : (req == null ? List.<String>of() : safeList(req.userIds()))) {
      if (raw == null) continue;
      String trimmed = raw.trim();
      if (!trimmed.isBlank()) {
        requested.add(trimmed);
      }
    }

    for (String userId : requested) {
      boolean isGlobalAdmin =
          userRoleRepository.existsByUserIdAndAppCodeAndRoleName(
              userId, GLOBAL_APP_CODE, GLOBAL_ADMIN_ROLE);
      if (!isGlobalAdmin) {
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "El usuario no tiene rol GLOBAL admin: " + userId);
      }
    }

    var affected = new LinkedHashSet<>(requested);
    appAdminUserRepository
        .findByAppCodeWithUser(app.getCode())
        .forEach(aa -> affected.add(aa.getUser().getUserId()));
    var before = new java.util.HashMap<String, Boolean>();
    affected.forEach(id -> before.put(id, privilegeNotice.wasPrivileged(id)));

    appAdminUserRepository.deleteByAppCode(app.getCode());

    for (String userId : requested) {
      User user =
          userRepository
              .findById(userId)
              .orElseThrow(
                  () ->
                      new ResponseStatusException(
                          HttpStatus.NOT_FOUND, "Usuario no encontrado: " + userId));
      AppAdminUser aa = new AppAdminUser();
      aa.setId(new AppAdminUserId(app.getId(), user.getUserId()));
      aa.setApp(app);
      aa.setUser(user);
      appAdminUserRepository.save(aa);
    }

    affected.forEach(id -> privilegeNotice.notifyIfChanged(id, before.get(id)));
    auditLogService.record(
        "SET_APP_ADMINS", "APP", app.getCode(), app.getCode(), String.join(",", requested));

    return listAppAdminUsers(app.getCode());
  }

  @Transactional(readOnly = true)
  public List<UserProfileResponse> searchGlobalAdminUsers(String q, int size) {
    int safeSize = Math.min(Math.max(1, size), 50);
    var pageable = PageRequest.of(0, safeSize, Sort.by("username"));
    var page =
        userRepository.searchByRole(
            GLOBAL_APP_CODE, GLOBAL_ADMIN_ROLE, q == null ? "" : q.trim(), pageable);
    return page.getContent().stream().map(this::toProfile).toList();
  }

  private App findApp(String code) {
    return appRepository
        .findByCode(code)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
  }

  private UserProfileResponse toProfile(User u) {
    return UserProfileResponse.from(u);
  }

  private static <T> List<T> safeList(List<T> list) {
    return Objects.requireNonNullElse(list, List.of());
  }
}
