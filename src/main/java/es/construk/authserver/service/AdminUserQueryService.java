package es.construk.authserver.service;

import es.construk.authserver.data.response.AppRolesResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.data.response.UserSummaryResponse;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminUserQueryService {

  private final UserRepository userRepository;
  private final UserRoleRepository userRoleRepository;

  @Transactional(readOnly = true)
  public List<UserSummaryResponse> listUsersByApp(String appCode) {
    return userRepository.findByAppCode(appCode).stream()
        .map(u -> toResponseForApp(u, appCode))
        .toList();
  }

  @Transactional(readOnly = true)
  public PagedResponse<UserSummaryResponse> listUsersByAppPage(
      String appCode, String q, String role, int page, int size) {
    int safePage = Math.max(0, page);
    int safeSize = Math.min(Math.max(1, size), 200);
    String query = q == null ? "" : q.trim();
    String roleFilter = role == null ? "" : role.trim();

    var pageable = PageRequest.of(safePage, safeSize, Sort.by("username"));
    var result =
        roleFilter.isBlank()
            ? userRepository.searchByApp(appCode, query, pageable)
            : userRepository.searchByRole(appCode, roleFilter, query, pageable);
    var items = result.getContent().stream().map(u -> toResponseForApp(u, appCode)).toList();
    return new PagedResponse<>(items, result.getTotalElements(), safePage, safeSize);
  }

  @Transactional(readOnly = true)
  public UserProfileResponse profile(String userId) {
    User u =
        userRepository
            .findById(userId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));
    return UserProfileResponse.from(u);
  }

  @Transactional(readOnly = true)
  public List<AppRolesResponse> rolesByUser(String userId) {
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

  private UserSummaryResponse toResponseForApp(User u, String appCode) {
    List<String> roles =
        u.getRoles().stream()
            .filter(ur -> ur.getRole().getApp().getCode().equals(appCode))
            .map(ur -> ur.getRole().getName())
            .toList();
    return new UserSummaryResponse(
        u.getUserId(), u.getUsername(), u.getEmail(), u.isEnabled(), roles);
  }
}
