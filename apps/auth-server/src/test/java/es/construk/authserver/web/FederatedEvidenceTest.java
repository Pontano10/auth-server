package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

class FederatedEvidenceTest {
  @Test
  void aProvidersSecondFactorIsItsOwnMarkerAndNeverALocalMfa() {
    var session = new MockHttpSession();
    AuthenticationEvidence.federated(session, 3, "c1");
    var plain = AuthenticationEvidence.get(session);
    assertEquals(List.of("fed"), plain.methods());
    assertFalse(plain.providerMfaFresh(Duration.ofMinutes(5)));

    AuthenticationEvidence.federated(session, 3, "c1", true);
    var evidence = AuthenticationEvidence.get(session);
    assertEquals(List.of("fed", "fedmfa"), evidence.methods());
    assertFalse(evidence.methods().contains("mfa"), "local checks look for mfa");
    assertTrue(evidence.providerMfaFresh(Duration.ofMinutes(5)));
    assertNull(evidence.factorProof());
  }

  @Test
  void theProvidersSecondFactorGoesStale() {
    var old =
        new AuthenticationEvidence(
            Instant.now().minusSeconds(600), List.of("fed", "fedmfa"), 1, null, "c1");
    assertFalse(old.providerMfaFresh(Duration.ofMinutes(5)));
    assertTrue(old.providerMfaFresh(Duration.ofMinutes(15)));
  }
}
