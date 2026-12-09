package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.*;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import es.construk.authserver.service.ClientAssertionReplayService;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * PERF-02: a request that holds the only main-pool connection inside its transaction can still
 * record an independent write. Before, the write asked the same pool for a second connection and,
 * with every connection held that way, the whole instance waited for the 30 s pool timeout.
 */
class IndependentWriteConnectionsTest {
  private HikariDataSource main;
  private IndependentWriteConnections writes;

  @BeforeEach
  void setUp() {
    var config = new HikariConfig();
    config.setJdbcUrl(
        "jdbc:h2:mem:independent-" + UUID.randomUUID() + ";MODE=PostgreSQL;DB_CLOSE_DELAY=-1");
    config.setUsername("sa");
    config.setMaximumPoolSize(1);
    config.setConnectionTimeout(250);
    config.setPoolName("main-under-test");
    main = new HikariDataSource(config);
    new JdbcTemplate(main)
        .execute(
            "CREATE TABLE oidc_client_assertion_replay (id VARCHAR(64) PRIMARY KEY,"
                + " client_id VARCHAR(100) NOT NULL, expires_at TIMESTAMP WITH TIME ZONE NOT NULL)");
    writes = new IndependentWriteConnections(main, 1);
  }

  @AfterEach
  void tearDown() {
    writes.destroy();
    main.close();
  }

  @Test
  void writesWhileTheOnlyMainConnectionIsHeldAndKeepsThemWhenTheRequestRollsBack() {
    assertTrue(writes.ownPool());
    var replay = replayService();
    var outer = new TransactionTemplate(new DataSourceTransactionManager(main));

    outer.executeWithoutResult(
        status -> {
          // The request's transaction holds the single main connection from here on.
          new JdbcTemplate(main).queryForObject("SELECT 1", Integer.class);
          replay.consume("client-a", "jti-1", Instant.now().plusSeconds(60));
          status.setRollbackOnly();
        });

    Integer stored =
        new JdbcTemplate(main)
            .queryForObject("SELECT COUNT(*) FROM oidc_client_assertion_replay", Integer.class);
    assertEquals(1, stored, "the replay id commits on its own, before and despite the rollback");
    assertThrows(
        es.construk.authserver.exception.OAuthClientAuthException.class,
        () -> replay.consume("client-a", "jti-1", Instant.now().plusSeconds(60)));
  }

  @Test
  void theOldSharedPoolWaitsForASecondConnectionAndTimesOut() {
    // Same write on the main pool (the behaviour before PERF-02): it needs a second connection.
    var shared = new IndependentWriteConnections(new JdbcTemplate(main));
    var outer = new TransactionTemplate(new DataSourceTransactionManager(main));
    assertThrows(
        org.springframework.transaction.CannotCreateTransactionException.class,
        () ->
            outer.executeWithoutResult(
                status -> {
                  new JdbcTemplate(main).queryForObject("SELECT 1", Integer.class);
                  shared.transactions().executeWithoutResult(inner -> {});
                }));
  }

  @Test
  void fallsBackToTheMainDataSourceWhenItIsNotAHikariPool() {
    var plain = new org.springframework.jdbc.datasource.SimpleDriverDataSource();
    assertFalse(new IndependentWriteConnections(plain, 1).ownPool());
    assertThrows(IllegalArgumentException.class, () -> new IndependentWriteConnections(main, 0));
    assertThrows(IllegalArgumentException.class, () -> new IndependentWriteConnections(main, 21));
  }

  private ClientAssertionReplayService replayService() {
    var beans = new StaticListableBeanFactory();
    beans.addBean("writes", writes);
    return new ClientAssertionReplayService(
        new JdbcTemplate(main), beans.getBeanProvider(IndependentWriteConnections.class));
  }
}
