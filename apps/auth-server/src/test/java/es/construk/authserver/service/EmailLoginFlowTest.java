package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.EmailLoginOverrideRepository;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.*;
import org.springframework.mock.web.MockHttpSession;

class EmailLoginFlowTest {
  UserRepository users = mock(UserRepository.class);
  IdentityMailService mail = mock(IdentityMailService.class);
  AccountSecurityService accounts = mock(AccountSecurityService.class);
  PrivilegedAccounts privileged = mock(PrivilegedAccounts.class);
  MfaPolicyService policy = mock(MfaPolicyService.class);
  AuditLogService audit = mock(AuditLogService.class);
  GlobalSecurityPolicyRepository global = mock(GlobalSecurityPolicyRepository.class);
  EmailLoginService service =
      new EmailLoginService(
          global,
          users,
          privileged,
          mail,
          policy,
          accounts,
          audit,
          LoginMethodsTestSupport.over(
              global, mock(EmailLoginOverrideRepository.class), null, mock(ClientRepository.class)));
  User user = mock(User.class);
  MockHttpSession session = new MockHttpSession();

  @BeforeEach
  void setUp() {
    when(user.getUserId()).thenReturn("u1");
    when(user.getUsername()).thenReturn("alice");
    when(user.isEnabled()).thenReturn(true);
    when(user.isEmailVerified()).thenReturn(true);
    when(user.getEmail()).thenReturn("a@example.org");
    when(users.findById("u1")).thenReturn(Optional.of(user));
    when(users.findByEmail("a@example.org")).thenReturn(Optional.of(user));
    when(users.findByUsername("alice")).thenReturn(Optional.of(user));
    when(accounts.isMfaAllowed("u1", "c1")).thenReturn(true);
    when(policy.emailSignInAllowed("u1", "c1")).thenReturn(true);
    when(mail.createLoginCode(any(), any(), any(), any())).thenReturn("n1");
  }

  void challenge() {
    session.setAttribute(EmailLoginService.ATTR_ID, "n1");
    session.setAttribute(EmailLoginService.ATTR_USER, "u1");
    session.setAttribute(EmailLoginService.ATTR_EXP, Instant.now().plusSeconds(60));
    session.setAttribute(EmailLoginService.ATTR_ATTEMPTS, 0);
  }

  @Test
  void theSwitchIsOffUntilASuperadminTurnsItOn() {
    assertFalse(service.enabled());
    var row = GlobalSecurityPolicyEntity.builder().id((short) 1).build();
    when(global.findById((short) 1)).thenReturn(Optional.of(row));
    assertFalse(service.enabled());
    row.setEmailLoginEnabled(true);
    assertTrue(service.enabled());
  }

  @Test
  void requestIgnoresBadIdentifiersAndSendsOnlyForEligibleAccounts() {
    for (String id : new String[] {null, "  ", "x".repeat(300), "nobody", "nobody@example.org"})
      service.request(new MockHttpSession(), "c1", id);
    verify(mail, never()).createLoginCode(any(), any(), any(), any());
    service.request(session, "c1", "A@Example.org");
    assertEquals("n1", session.getAttribute(EmailLoginService.ATTR_ID));
    assertEquals("alice", service.usernameOf("u1"));
    // inside the cooldown nothing more is sent
    service.request(session, "c1", "alice");
    verify(mail, times(1)).createLoginCode(any(), any(), any(), any());
  }

  @Test
  void aFailingMailQueueLeavesNoChallenge() {
    when(mail.createLoginCode(any(), any(), any(), any())).thenThrow(new IllegalStateException());
    service.request(session, "c1", "alice");
    assertNull(session.getAttribute(EmailLoginService.ATTR_ID));
  }

  @Test
  void verifyHandlesMissingExpiredWrongAndRightCodes() {
    assertNull(service.verify(session, "c1", "12345678", "ip", "ua"));
    challenge();
    session.setAttribute(EmailLoginService.ATTR_EXP, Instant.now().minusSeconds(1));
    assertNull(service.verify(session, "c1", "12345678", "ip", "ua"));
    assertNull(session.getAttribute(EmailLoginService.ATTR_ID));

    challenge();
    session.setAttribute(EmailLoginService.ATTR_ATTEMPTS, EmailLoginService.MAX_ATTEMPTS);
    assertNull(service.verify(session, "c1", "12345678", "ip", "ua"));

    challenge();
    when(mail.verifyLoginCode("n1", "u1", "")).thenReturn(false);
    assertNull(service.verify(session, "c1", null, "ip", "ua"));
    assertEquals(1, session.getAttribute(EmailLoginService.ATTR_ATTEMPTS));
    session.setAttribute(EmailLoginService.ATTR_ATTEMPTS, EmailLoginService.MAX_ATTEMPTS - 1);
    assertNull(service.verify(session, "c1", "00000000", "ip", "ua"));
    assertNull(session.getAttribute(EmailLoginService.ATTR_ID));
    verify(accounts, times(2)).onUnauthenticatedMfaFailure("u1", "c1", "ip", "ua");
    verify(accounts, never()).onMfaFailure(any(), any(), any(), any());

    challenge();
    when(mail.verifyLoginCode("n1", "u1", "12345678")).thenReturn(true);
    assertEquals("u1", service.verify(session, "c1", " 12345678 ", "ip", "ua"));
    verify(audit).record(eq("EMAIL_LOGIN"), any(), eq("u1"), any(), any());
  }

  @Test
  void aCorrectCodeIsRefusedIfTheAccountStoppedBeingEligible() {
    challenge();
    when(mail.verifyLoginCode("n1", "u1", "12345678")).thenReturn(true);
    when(privileged.isPrivileged("u1")).thenReturn(true);
    assertNull(service.verify(session, "c1", "12345678", "ip", "ua"));
    challenge();
    when(users.findById("u1")).thenReturn(Optional.empty());
    assertNull(service.verify(session, "c1", "12345678", "ip", "ua"));
  }
}
