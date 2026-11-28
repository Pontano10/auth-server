package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.data.request.ProvisionUserRequest;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.RoleRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.TemporaryPasswordSupport;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class ProvisioningServiceTest {

  @Mock private UserRepository userRepository;
  @Mock private RoleRepository roleRepository;
  @Mock private UserRoleRepository userRoleRepository;
  @Mock private UserGroupRepository userGroupRepository;
  @Mock private PasswordEncoder passwordEncoder;
  @Mock private PasswordStrengthService passwordStrengthService;
  @Mock private PasswordHistoryService passwordHistoryService;
  @Mock private AuthorizationRevocationService credentialRevocationService;
  @Mock private UserLifecycleEvents lifecycleEvents;

  @InjectMocks private ProvisioningService service;

  @Test
  void provisionUser_ignoresUnknownSubOnCreate_andLetsJpaGenerateId() {
    ProvisionUserRequest req =
        new ProvisionUserRequest(
            "non-existing-sub",
            "new.user",
            "new.user@test.local",
            false,
            null,
            "MyPassword123!",
            List.of());

    when(userRepository.findById("non-existing-sub")).thenReturn(Optional.empty());
    when(userRepository.findByUsername("new.user")).thenReturn(Optional.empty());
    when(passwordEncoder.encode("MyPassword123!")).thenReturn("encoded-hash");
    when(userRepository.save(any(User.class)))
        .thenAnswer(
            invocation -> {
              User u = invocation.getArgument(0);
              u.setUserId("generated-id");
              return u;
            });
    when(userRoleRepository.findByIdUserId("generated-id")).thenReturn(List.of());

    service.provisionUser("APP", req);

    ArgumentCaptor<User> savedCaptor = ArgumentCaptor.forClass(User.class);
    verify(userRepository).save(savedCaptor.capture());
    User savedBeforeJpa = savedCaptor.getValue();
    assertNotEquals("non-existing-sub", savedBeforeJpa.getUserId());
    assertEquals("new.user", savedBeforeJpa.getUsername());
    assertEquals(
        TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT,
        savedBeforeJpa.getPasswordChangedAt());
    verify(passwordHistoryService).record("generated-id", "encoded-hash");
  }

  @Test
  void provisionUser_updatesBySubWhenPresent() {
    User existing = new User();
    existing.setUserId("user-1");
    existing.setUsername("old.user");
    existing.setRequireMfa(true);
    existing.setMfaMethod("EMAIL_CODE");
    existing.setEmail("renamed@test.local");
    existing.setPasswordHash("old-hash");
    existing.setEnabled(true);

    ProvisionUserRequest req =
        new ProvisionUserRequest(
            "user-1", "renamed.user", "renamed@test.local", true, "EMAIL_CODE", null, List.of());

    when(userRepository.findById("user-1")).thenReturn(Optional.of(existing));
    when(userRepository.findByUserIdForUpdate("user-1")).thenReturn(Optional.of(existing));
    when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(userRoleRepository.findByIdUserId("user-1")).thenReturn(List.of(appRole("user-1")));
    when(userGroupRepository.findInheritedRoles("user-1")).thenReturn(List.of());

    service.provisionUser("APP", req);

    verify(userRepository).save(eq(existing));
    assertEquals("renamed.user", existing.getUsername());
    assertEquals("renamed@test.local", existing.getEmail());
    assertEquals("EMAIL_CODE", existing.getMfaMethod());
  }

  @Test
  void provisionUser_withTempPassword_marksTemporary() {
    User existing = new User();
    existing.setUserId("user-2");
    existing.setUsername("user.two");
    existing.setEmail("user.two@test.local");
    existing.setPasswordHash("old-hash");
    existing.setEnabled(true);

    ProvisionUserRequest req =
        new ProvisionUserRequest(
            "user-2",
            "user.two",
            "user.two@test.local",
            false,
            null,
            "AnotherPassword123!",
            List.of());

    when(userRepository.findById("user-2")).thenReturn(Optional.of(existing));
    when(userRepository.findByUserIdForUpdate("user-2")).thenReturn(Optional.of(existing));
    when(passwordEncoder.encode("AnotherPassword123!")).thenReturn("encoded-new-hash");
    when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(userRoleRepository.findByIdUserId("user-2")).thenReturn(List.of(appRole("user-2")));
    when(userGroupRepository.findInheritedRoles("user-2")).thenReturn(List.of());

    service.provisionUser("APP", req);

    assertEquals("encoded-new-hash", existing.getPasswordHash());
    assertEquals(
        TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT, existing.getPasswordChangedAt());
    verify(passwordHistoryService).record("user-2", "encoded-new-hash");
  }

  private static UserRole appRole(String userId) {
    App app = new App();
    app.setCode("APP");
    Role role = new Role();
    role.setId(1L);
    role.setName("reader");
    role.setApp(app);
    User user = new User();
    user.setUserId(userId);
    UserRole link = new UserRole();
    link.setId(new UserRoleId(userId, 1L));
    link.setUser(user);
    link.setRole(role);
    return link;
  }
}
