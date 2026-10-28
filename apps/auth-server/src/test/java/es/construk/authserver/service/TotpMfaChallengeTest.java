package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.service.mail.IdentityMailService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

class TotpMfaChallengeTest {
  final TotpService totp = mock(TotpService.class);
  final MfaService service =
      new MfaService(mock(IdentityMailService.class), mock(CoordinateCardService.class), totp);

  @Test
  void challengeNeedsNothingSentAndVerifyDelegatesToTheUsersAuthenticator() {
    var session = new MockHttpSession();
    var challenge = service.startChallenge(session, MfaMethod.TOTP, null, "u1");
    assertEquals(MfaMethod.TOTP, challenge.getMethod());
    assertNull(challenge.getMaskedDestination());
    assertNull(challenge.getCell());

    when(totp.verifyLogin("u1", "123456")).thenReturn(false, true);
    assertFalse(service.verify(session, "123456", "u1"));
    assertNotNull(service.currentChallenge(session), "a wrong code keeps the challenge");
    assertTrue(service.verify(session, " 123456 ", "u1"));
    assertNull(service.currentChallenge(session), "a right code is one-shot");
  }
}
