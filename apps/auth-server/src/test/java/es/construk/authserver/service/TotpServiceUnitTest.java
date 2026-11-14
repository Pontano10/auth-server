package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserTotp;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserTotpRepository;
import es.construk.authserver.security.SecretEnvelope;
import es.construk.authserver.security.Totp;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

/** Branches of the authenticator-app factor that the flow tests do not reach. */
class TotpServiceUnitTest {
  private final UserRepository users = mock(UserRepository.class);
  private final UserTotpRepository totps = mock(UserTotpRepository.class);
  private final SecretEnvelope envelope = mock(SecretEnvelope.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  private final IdentityMailService mail = mock(IdentityMailService.class);
  private final TotpService service =
      new TotpService(users, totps, mock(RecentIdentityAuthentication.class), envelope, audit, mail);
  private final User user = new User();
  private final String secret = Totp.newSecret();

  @BeforeEach
  void fixture() {
    user.setUserId("u");
    user.setUsername("alice");
    when(users.findByUserIdForUpdate("u")).thenReturn(Optional.of(user));
    when(envelope.seal(anyString(), eq("totp:u"))).thenAnswer(call -> "sealed:" + call.getArgument(0));
    when(envelope.open(anyString(), eq("totp:u"))).thenReturn(secret);
  }

  private UserTotp row(boolean confirmed) {
    var row = new UserTotp();
    row.setUserId("u");
    row.setSecret("sealed");
    row.setConfirmedAt(confirmed ? Instant.now() : null);
    when(totps.findById("u")).thenReturn(Optional.of(row));
    return row;
  }

  private String currentCode() {
    return Totp.codeAt(secret, Instant.now().getEpochSecond());
  }

  @Test
  void statusDistinguishesNoneFromPendingAndEnabled() {
    when(totps.findById("u")).thenReturn(Optional.empty());
    assertEquals(new TotpService.Status(false, false), service.status("u"));
    row(false);
    assertEquals(new TotpService.Status(false, true), service.status("u"));
    row(true);
    assertEquals(new TotpService.Status(true, false), service.status("u"));
  }

  @Test
  void beginCreatesOrRestartsAPendingEnrolmentButNeverReplacesAnActiveOne() {
    when(totps.findById("u")).thenReturn(Optional.empty());
    var first = service.begin("u");
    assertTrue(first.uri().contains("alice"));
    assertEquals("TotpEnrollment[redacted]", first.toString());

    user.setEmail("alice@example.test");
    var pending = row(false);
    pending.setFailedConfirmations(3);
    var again = service.begin("u");
    assertTrue(again.uri().contains("alice%40example.test") || again.uri().contains("alice@example.test"));
    assertEquals(0, pending.getFailedConfirmations());
    assertEquals("sealed:" + again.secret(), pending.getSecret());

    row(true);
    assertThrows(ResponseStatusException.class, () -> service.begin("u"));
    when(users.findByUserIdForUpdate("missing")).thenReturn(Optional.empty());
    assertThrows(ResponseStatusException.class, () -> service.begin("missing"));
  }

  @Test
  void confirmCountsFailuresCancelsAfterFiveAndEnablesOnAMatch() {
    when(totps.findById("u")).thenReturn(Optional.empty());
    assertThrows(ResponseStatusException.class, () -> service.confirm("u", "000000"));
    row(true);
    assertThrows(ResponseStatusException.class, () -> service.confirm("u", "000000"));

    var pending = row(false);
    assertFalse(service.confirm("u", "not-a-code"));
    assertEquals(1, pending.getFailedConfirmations());
    pending.setFailedConfirmations(4);
    assertFalse(service.confirm("u", "not-a-code"));
    verify(totps).delete(pending);

    pending.setFailedConfirmations(2);
    assertTrue(service.confirm("u", currentCode()));
    assertNotNull(pending.getConfirmedAt());
    assertEquals(0, pending.getFailedConfirmations());
    assertEquals(TotpService.METHOD, user.getMfaMethod());
    assertTrue(user.isRequireMfa());
    verify(audit).record("TOTP_ENABLED", "USER", "u", null, null);
  }

  @Test
  void disableFallsBackToEmailOnlyWhenTheAccountHasAMailbox() {
    when(totps.findById("u")).thenReturn(Optional.empty());
    service.disable("u");
    verify(totps, never()).delete(any());

    // A pending enrolment is removed without touching the active method.
    user.setMfaMethod("EMAIL_CODE");
    service.disable(row(false).getUserId());
    assertEquals("EMAIL_CODE", user.getMfaMethod());
    // A confirmed row whose owner uses another method keeps that method.
    service.disable(row(true).getUserId());
    assertEquals("EMAIL_CODE", user.getMfaMethod());

    for (String email : new String[] {null, " "}) {
      user.setMfaMethod(TotpService.METHOD);
      user.setRequireMfa(true);
      user.setEmail(email);
      service.disable(row(true).getUserId());
      assertNull(user.getMfaMethod());
      assertFalse(user.isRequireMfa());
    }
    user.setMfaMethod(TotpService.METHOD);
    user.setEmail("alice@example.test");
    service.disable(row(true).getUserId());
    assertEquals("EMAIL_CODE", user.getMfaMethod());
    assertTrue(user.isRequireMfa());
    verify(audit, times(5)).record("TOTP_DISABLED", "USER", "u", null, null);
  }

  @Test
  void loginNeedsAConfirmedFactorAndRejectsAReplayedStep() {
    when(totps.findById("u")).thenReturn(Optional.empty());
    assertFalse(service.verifyLogin("u", currentCode()));
    row(false);
    assertFalse(service.verifyLogin("u", currentCode()));
    var active = row(true);
    assertFalse(service.verifyLogin("u", "not-a-code"));
    assertTrue(service.verifyLogin("u", currentCode()));
    assertTrue(active.getLastStep() > 0);
    active.setLastStep(Long.MAX_VALUE);
    assertFalse(service.verifyLogin("u", currentCode()));
  }
}
