package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.service.ClientAssertionReplayService;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.jdbc.Sql;

@Sql(
    statements =
        "CREATE TABLE IF NOT EXISTS oidc_client_assertion_replay ("
            + "id varchar(64) NOT NULL PRIMARY KEY, client_id varchar(100) NOT NULL, "
            + "expires_at timestamp with time zone NOT NULL)")
class ClientAssertionReplayIntegrationTest extends SecurityFlowTestSupport {
  @Autowired ClientAssertionReplayService replayService;

  @Test
  void replayIsRejectedAfterItsIndependentTransactionCommits() throws Exception {
    var fixture = fixture(true);
    String jti = "integration-" + UUID.randomUUID();
    Instant retainUntil = Instant.now().plusSeconds(60);

    replayService.consume(fixture.client().getClientId(), jti, retainUntil);

    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT count(*) FROM oidc_client_assertion_replay WHERE client_id = ?",
            Integer.class,
            fixture.client().getClientId()));
    assertThrows(
        OAuthClientAuthException.class,
        () -> replayService.consume(fixture.client().getClientId(), jti, retainUntil));
  }
}
