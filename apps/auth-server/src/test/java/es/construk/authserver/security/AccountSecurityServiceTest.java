package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.AuthLoginEventService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AccountSecurityServiceTest {

  @Mock private UserAppStateRepository stateRepo;
  @Mock private PasswordHistoryService passwordHistoryService;
  @Mock private SecurityPolicyService policySvc;
  @Mock private AuthLoginEventService authLoginEventService;
  @Mock private IdentityMailService mail;
  @Mock private ClientRepository clientRepository;
  @Mock private UserRepository userRepository;

  @InjectMocks private AccountSecurityService service;

  @Test
  void enforcePasswordAgeOrThrow_temporaryPasswordAlwaysExpires() {
    User user = new User();
    user.setUserId("user-1");
    user.setPasswordChangedAt(TemporaryPasswordSupport.TEMPORARY_PASSWORD_CHANGED_AT);

    when(userRepository.findById("user-1")).thenReturn(Optional.of(user));

    assertThrows(
        PasswordExpiredException.class,
        () -> service.enforcePasswordAgeOrThrow("user-1", "client-1"));
  }
}
