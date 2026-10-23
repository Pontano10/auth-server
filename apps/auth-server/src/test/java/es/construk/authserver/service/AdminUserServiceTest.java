package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.TemporaryPasswordSupport;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class AdminUserServiceTest {

  @Mock private UserRepository userRepository;
  @Mock private PasswordEncoder passwordEncoder;
  @Mock private AuditLogService auditLogService;
  @Mock private PasswordStrengthService passwordStrengthService;
  @Mock private PasswordHistoryService passwordHistoryService;
  @Mock private AuthorizationRevocationService credentialRevocationService;

  @InjectMocks private AdminUserService service;

  @Test
  void changePassword_temporaryTrue_marksTemporary() {
    User user = new User();
    user.setUserId("user-1");
    user.setUsername("user.one");
    user.setPasswordHash("old-hash");

    when(userRepository.findByUserIdForUpdate("user-1")).thenReturn(Optional.of(user));
    when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(passwordEncoder.encode("MyPassword123!")).thenReturn("encoded-hash");

    service.changePassword("user-1", "MyPassword123!", true, "APP");

    assertEquals("encoded-hash", user.getPasswordHash());
    assertEquals(
        TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT, user.getPasswordChangedAt());
    verify(passwordHistoryService).record("user-1", "encoded-hash");
  }

  @Test
  void changePassword_temporaryFalse_setsCurrentTimestamp() {
    User user = new User();
    user.setUserId("user-2");
    user.setUsername("user.two");
    user.setPasswordHash("old-hash");

    when(userRepository.findByUserIdForUpdate("user-2")).thenReturn(Optional.of(user));
    when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(passwordEncoder.encode("MyPassword456!")).thenReturn("encoded-hash-2");

    service.changePassword("user-2", "MyPassword456!", false, "APP");

    assertEquals("encoded-hash-2", user.getPasswordHash());
    assertNotEquals(
        TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT, user.getPasswordChangedAt());
  }
}
