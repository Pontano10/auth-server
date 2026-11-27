package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

class FederatedEvidenceTest {
  @Test
  void aProvidersSignInIsOneFactorAndItsOwnSecondFactorNeverCounts() {
    var session = new MockHttpSession();
    AuthenticationEvidence.federated(session, 3, "c1");
    var plain = AuthenticationEvidence.get(session);
    assertEquals(List.of("fed"), plain.methods());
    assertTrue(plain.hasPrimaryFactor());
    assertEquals(List.of(), plain.secondFactors(), "the provider's MFA is not ours");
    assertNull(plain.factorProof());

    // A local second factor afterwards is what counts.
    AuthenticationEvidence.secondFactor(session, "urn:construk:amr:totp");
    var withMfa = AuthenticationEvidence.get(session);
    assertEquals(List.of("fed", "mfa", "urn:construk:amr:totp"), withMfa.methods());
    assertEquals(List.of("urn:construk:amr:totp"), withMfa.secondFactors());
  }

  @Test
  void cumulativeFactorsAreRecordedInOrderAndEachOnce() {
    var session = new MockHttpSession();
    AuthenticationEvidence.password(session, 1, "c1");
    AuthenticationEvidence.secondFactor(session, "urn:construk:amr:totp");
    AuthenticationEvidence.secondFactor(session, "otp");
    AuthenticationEvidence.secondFactor(session, "urn:construk:amr:totp");
    var e = AuthenticationEvidence.get(session);
    assertEquals(List.of("urn:construk:amr:totp", "otp"), e.secondFactors());
  }

  @Test
  void evidenceWithoutAKnownFirstFactorIsNotASignIn() {
    var odd = new AuthenticationEvidence(Instant.now(), List.of("mfa", "otp"), 1, null, "c1");
    assertFalse(odd.hasPrimaryFactor());
    assertFalse(new AuthenticationEvidence(Instant.now(), List.of(), 1).hasPrimaryFactor());
  }
}
