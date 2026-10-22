package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class SharedStateKeyHasherTest {
  private final SharedStateKeyHasher hasher =
      new SharedStateKeyHasher("test-only-pepper-with-at-least-32-characters");

  @Test
  void hashesOpaqueIdentitiesAndSeparatesTheirDomains() {
    String sessionId = hasher.bffSessionId("sid-123");
    String subject = hasher.bffSubject("sid-123");

    assertEquals(64, sessionId.length());
    assertNotEquals("sid-123", sessionId);
    assertNotEquals(sessionId, subject);
    assertEquals(sessionId, hasher.bffSessionId("sid-123"));
    assertNull(hasher.bffSessionId(null));
    assertNull(hasher.bffSubject(null));
  }

  @Test
  void advisoryLockKeyIsStableSecretAndSessionSpecific() {
    var first = hasher.authorizationSessionLock("session-a");
    var same = hasher.authorizationSessionLock("session-a");
    var second = hasher.authorizationSessionLock("session-b");

    assertEquals(first, same);
    assertNotEquals(first, second);
    assertFalse(first.first() == 0 && first.second() == 0);
  }
}
