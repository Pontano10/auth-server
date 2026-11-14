package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.service.mail.IdentityMailService;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.server.ResponseStatusException;

class MfaChallengeCoverageTest {
  final IdentityMailService mail = mock(IdentityMailService.class);
  final CoordinateCardService cards = mock(CoordinateCardService.class);
  final MfaService service = new MfaService(mail, cards, mock(TotpService.class));

  @org.junit.jupiter.api.BeforeEach
  void notificationStoreFixture() {
    when(mail.createMfa(anyString(), anyString(), any())).thenReturn("notification-id");
    when(mail.verifyMfa(eq("notification-id"), eq("user"), eq("123456"))).thenReturn(true, false);
  }

  @Test
  void absentExpiredOrInvalidChallengesCannotBeVerified() {
    assertNull(service.currentChallenge(null));
    assertNull(service.currentChallenge(new MockHttpSession()));
    var s = new MockHttpSession();
    s.setAttribute(MfaService.ATTR_METHOD, MfaMethod.EMAIL_CODE);
    assertNull(service.currentChallenge(s));
    s.setAttribute(MfaService.ATTR_EXP, Instant.EPOCH);
    assertNull(service.currentChallenge(s));
    assertFalse(service.verify(s, "code", "user"));
    assertFalse(service.verify(null, "code", "user"));
    assertFalse(service.verify(s, null, "user"));
    assertFalse(service.verify(s, "x".repeat(129), "user"));
    s.setAttribute(MfaService.ATTR_EXP, Instant.now().plusSeconds(60));
    assertFalse(service.verify(s, "code", "user"));
    s.setAttribute(MfaService.ATTR_METHOD, MfaMethod.NONE);
    assertFalse(service.verify(s, "code", "user"));
    s.setAttribute(MfaService.ATTR_ATTEMPTS, 0);
    s.setAttribute(MfaService.ATTR_METHOD, MfaMethod.EMAIL_CODE);
    assertFalse(service.verify(s, "code", "user"));
    s.setAttribute(MfaService.ATTR_NOTIFICATION, "123456");
    assertFalse(service.verify(s, "short", "user"));
    assertFalse(service.verify(s, "654321", "user"));
    service.clear(null);
    service.clear(s);
    assertNull(service.currentChallenge(s));
    assertThrows(
        NullPointerException.class,
        () -> service.startChallenge(s, null, "email@example.test", "user"));
    for (String email : Arrays.asList(null, " "))
      assertEquals(
          409,
          assertThrows(
                  ResponseStatusException.class,
                  () ->
                      service.startChallenge(
                          new MockHttpSession(), MfaMethod.EMAIL_CODE, email, "user"))
              .getStatusCode()
              .value());
  }

  @Test
  void emailMaskingAndResendCooldown() throws Exception {
    for (String email :
        List.of("invalid", "@ab", "a@ab", "ab@example.test", "alice@example.test")) {
      var s = new MockHttpSession();
      var challenge = service.startChallenge(s, MfaMethod.EMAIL_CODE, email, "user");
      assertNotNull(challenge.getMaskedDestination());
      assertEquals(challenge, service.currentChallenge(s));
      assertEquals(
          429,
          assertThrows(
                  ResponseStatusException.class,
                  () -> service.startChallenge(s, MfaMethod.EMAIL_CODE, email, "user"))
              .getStatusCode()
              .value());
      s.setAttribute("mfa.last_sent", Instant.EPOCH);
      assertNotNull(service.startChallenge(s, MfaMethod.EMAIL_CODE, email, "user"));
    }
    verify(mail, times(10)).createMfa(eq("user"), anyString(), any());
  }

  @Test
  void coordinateChallengesRejectMissingCellAndConsumeSuccess() {
    var s = new MockHttpSession();
    when(cards.randomCell("user")).thenReturn("A1");
    var challenge = service.startChallenge(s, MfaMethod.COORDINATE_CARD, null, "user");
    assertEquals("A1", challenge.getCell());
    assertFalse(service.verify(s, "wrong", "user"));
    when(cards.verifyCell("user", "A1", "OK")).thenReturn(true);
    assertTrue(service.verify(s, " OK ", "user"));
    assertFalse(service.verify(s, "OK", "user"));
    s = new MockHttpSession();
    service.startChallenge(s, MfaMethod.COORDINATE_CARD, null, "user");
    s.removeAttribute(MfaService.ATTR_CELL);
    assertFalse(service.verify(s, "OK", "user"));
  }

  @Test
  void concurrentVerificationConsumesTheChallengeExactlyOnce() throws Exception {
    var session = new MockHttpSession();
    service.startChallenge(session, MfaMethod.EMAIL_CODE, "alice@example.test", "user");
    String code = "123456";
    var pool = Executors.newFixedThreadPool(8);
    var ready = new CountDownLatch(8);
    var start = new CountDownLatch(1);
    try {
      List<Future<Boolean>> results = new ArrayList<>();
      for (int i = 0; i < 8; i++)
        results.add(
            pool.submit(
                () -> {
                  ready.countDown();
                  assertTrue(start.await(10, TimeUnit.SECONDS));
                  return service.verify(session, code, "user");
                }));
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      start.countDown();
      int successes = 0;
      for (var result : results) if (result.get(120, TimeUnit.SECONDS)) successes++;
      assertEquals(1, successes);
      assertNull(service.currentChallenge(session));
      verify(mail).createMfa(eq("user"), anyString(), any());
    } finally {
      start.countDown();
      pool.shutdownNow();
      assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
    }
  }
}
