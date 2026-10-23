package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.OAuthClientAuthException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

class ClientAssertionReplayServiceTest {
  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final ClientAssertionReplayService service = new ClientAssertionReplayService(jdbc);

  @Test
  void storesOnlyAStableDigestOfClientAndAssertionId() throws Exception {
    Instant retainUntil = Instant.parse("2026-10-23T12:00:00Z");
    service.consume("client", "assertion-id", retainUntil);

    var sql =
        org.mockito.ArgumentCaptor.forClass(String.class);
    var values = org.mockito.ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).update(sql.capture(), values.capture());
    assertTrue(sql.getValue().contains("oidc_client_assertion_replay"));
    Object[] stored = values.getValue();
    String expectedId = digest("6:clientassertion-id");
    assertEquals(expectedId, stored[0]);
    assertEquals("client", stored[1]);
    assertEquals(java.sql.Timestamp.from(retainUntil), stored[2]);
    assertFalse(expectedId.contains("assertion-id"));
  }

  @Test
  void duplicateAssertionIdBecomesInvalidClient() {
    doThrow(new DuplicateKeyException("duplicate"))
        .when(jdbc)
        .update(anyString(), any(Object[].class));
    assertThrows(
        OAuthClientAuthException.class,
        () -> service.consume("client", "assertion-id", Instant.now().plusSeconds(30)));
  }

  private static String digest(String value) throws Exception {
    return HexFormat.of()
        .formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
  }
}
