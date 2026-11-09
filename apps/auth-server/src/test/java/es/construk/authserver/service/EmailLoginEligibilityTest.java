package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.util.List;
import org.junit.jupiter.api.*;

class EmailLoginEligibilityTest {
  GlobalSecurityPolicyRepository global = mock(GlobalSecurityPolicyRepository.class);
  UserRepository users = mock(UserRepository.class);
  UserRoleRepository roles = mock(UserRoleRepository.class);
  AppAdminUserRepository appAdmins = mock(AppAdminUserRepository.class);
  PrivilegedAccounts privileged = new PrivilegedAccounts(roles, appAdmins);
  MfaPolicyService policy = mock(MfaPolicyService.class);
  AccountSecurityService accounts = mock(AccountSecurityService.class);
  EmailLoginService service;
  User user = mock(User.class);

  @BeforeEach
  void setUp() {
    service =
        new EmailLoginService(
            global,
            users,
            privileged,
            mock(IdentityMailService.class),
            policy,
            accounts,
            mock(AuditLogService.class));
    when(user.getUserId()).thenReturn("u1");
    when(user.isEnabled()).thenReturn(true);
    when(user.isEmailVerified()).thenReturn(true);
    when(user.getEmail()).thenReturn("a@example.org");
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(true);
    when(appAdmins.findAppsManagedByUserId(any())).thenReturn(List.of());
  }

  @Test
  void theSwitchComesFromTheGlobalPolicyAndDefaultsToOff() {
    assertFalse(service.enabled());
    var row = es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity.builder().id((short) 1).build();
    when(global.findById((short) 1)).thenReturn(java.util.Optional.of(row));
    assertFalse(service.enabled());
    row.setEmailLoginEnabled(true);
    assertTrue(service.enabled());
  }

  @Test
  void anOrdinaryVerifiedAccountIsEligible() {
    assertTrue(service.eligible(user, "c1"));
  }

  @Test
  void disabledUnverifiedOrBadMailboxAreNot() {
    when(user.isEnabled()).thenReturn(false);
    assertFalse(service.eligible(user, "c1"));
    when(user.isEnabled()).thenReturn(true);
    when(user.isEmailVerified()).thenReturn(false);
    assertFalse(service.eligible(user, "c1"));
    when(user.isEmailVerified()).thenReturn(true);
    when(user.getEmail()).thenReturn("not a mailbox\r\n");
    assertFalse(service.eligible(user, "c1"));
  }

  @Test
  void administratorsAreNeverEligible() {
    when(roles.existsByUserIdAndAppCodeAndRoleName("u1", "GLOBAL", "admin")).thenReturn(true);
    assertFalse(service.eligible(user, "c1"));
    when(roles.existsByUserIdAndAppCodeAndRoleName("u1", "GLOBAL", "admin")).thenReturn(false);
    when(roles.existsByUserIdAndAppCodeAndRoleName("u1", "GLOBAL", "superadmin")).thenReturn(true);
    assertFalse(service.eligible(user, "c1"));
    when(roles.existsByUserIdAndAppCodeAndRoleName("u1", "GLOBAL", "superadmin")).thenReturn(false);
    when(appAdmins.findAppsManagedByUserId("u1")).thenReturn(List.of(mock(es.construk.authserver.jpa.entity.App.class)));
    assertFalse(service.eligible(user, "c1"));
  }

  @Test
  void aLockedAccountIsNot() {
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(false);
    assertFalse(service.eligible(user, "c1"));
  }

  @Test
  void whenTheOnlySecondFactorIsTheSameMailboxItIsNot() {
    when(policy.isMfaRequired("u1", "c1")).thenReturn(true);
    when(policy.preferredMethod("u1", "c1")).thenReturn(MfaMethod.EMAIL_CODE);
    assertFalse(service.eligible(user, "c1"));
    when(policy.preferredMethod("u1", "c1")).thenReturn(MfaMethod.TOTP);
    assertTrue(service.eligible(user, "c1"));
    when(policy.isMfaRequired("u1", "c1")).thenThrow(new IllegalStateException());
    assertFalse(service.eligible(user, "c1"));
  }
}
