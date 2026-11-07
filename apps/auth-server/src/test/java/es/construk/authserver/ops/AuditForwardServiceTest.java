package es.construk.authserver.ops;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.sun.net.httpserver.HttpServer;
import io.micrometer.core.instrument.Metrics;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

class AuditForwardServiceTest {
  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final List<String> bodies = new CopyOnWriteArrayList<>();
  private final List<String> auth = new CopyOnWriteArrayList<>();
  private final AtomicInteger status = new AtomicInteger(200);
  private HttpServer server;
  private String url;
  private final io.micrometer.core.instrument.simple.SimpleMeterRegistry registry =
      new io.micrometer.core.instrument.simple.SimpleMeterRegistry();

  @BeforeEach
  void start() throws Exception {
    Metrics.addRegistry(registry);
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/events",
        exchange -> {
          bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          auth.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
          exchange.sendResponseHeaders(status.get(), -1);
          exchange.close();
        });
    server.start();
    url = "http://127.0.0.1:" + server.getAddress().getPort() + "/events";
  }

  @AfterEach
  void stop() {
    Metrics.removeRegistry(registry);
    server.stop(0);
  }

  private AuditForwardService service(String token, int batch) {
    var props =
        new AuditForwardProperties(url, token, batch, Duration.ofSeconds(5), null, true);
    return new AuditForwardService(
        jdbc,
        props,
        JsonMapper.builder().build(),
        HttpClient.newHttpClient(),
        Clock.fixed(Instant.parse("2026-11-07T00:00:00Z"), ZoneOffset.UTC));
  }

  private static Map<String, Object> row(String id, String at) {
    var m = new java.util.HashMap<String, Object>();
    m.put("id", id);
    m.put("created_at", Timestamp.from(Instant.parse(at)));
    m.put("actor", "u1");
    m.put("action", "CREATE_APP");
    m.put("target_type", "APP");
    m.put("target_id", "a");
    m.put("app_code", null);
    m.put("details", null);
    m.put("request_id", "r");
    return m;
  }

  private void rows(List<Map<String, Object>> cursor, List<Map<String, Object>> events) {
    when(jdbc.queryForList(startsWith("SELECT last_created_at"), eq(AuditForwardService.CURSOR)))
        .thenReturn(cursor);
    when(jdbc.queryForList(startsWith("SELECT id, created_at"), any(Object[].class)))
        .thenReturn(events);
  }

  @Test
  void nothingPendingSendsNothing() throws Exception {
    rows(List.of(), List.of());
    assertEquals(0, service("", 10).forwardBatch());
    assertTrue(bodies.isEmpty());
    verify(jdbc, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void sendsBatchWithBearerAndInsertsCursorOnFirstRun() throws Exception {
    rows(List.of(), List.of(row("a1", "2026-11-06T10:00:00Z"), row("a2", "2026-11-06T10:00:01Z")));
    when(jdbc.update(startsWith("UPDATE audit_forward_cursor"), any(Object[].class))).thenReturn(0);
    assertEquals(2, service("secret", 10).forwardBatch());
    assertEquals("Bearer secret", auth.get(0));
    assertTrue(bodies.get(0).contains("\"id\":\"a1\"") && bodies.get(0).contains("\"events\""));
    verify(jdbc).update(startsWith("INSERT INTO audit_forward_cursor"), any(Object[].class));
  }

  @Test
  void advancesExistingCursorAndSendsNoAuthorizationWithoutToken() throws Exception {
    rows(
        List.of(Map.of("last_created_at", Timestamp.from(Instant.EPOCH), "last_id", "x")),
        List.of(row("a1", "2026-11-06T10:00:00Z")));
    when(jdbc.update(startsWith("UPDATE audit_forward_cursor"), any(Object[].class))).thenReturn(1);
    assertEquals(1, service("", 10).forwardBatch());
    assertEquals("null", auth.get(0));
    verify(jdbc, never()).update(startsWith("INSERT"), any(Object[].class));
  }

  @Test
  void collectorErrorKeepsCursorAndIsCounted() {
    rows(List.of(), List.of(row("a1", "2026-11-06T10:00:00Z")));
    status.set(503);
    double before = Metrics.counter("auth.audit.forward.failures").count();
    var svc = service("", 10);
    assertDoesNotThrow(svc::scheduled);
    assertEquals(before + 1, Metrics.counter("auth.audit.forward.failures").count());
    verify(jdbc, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void fullBatchesRepeatUntilDrained() {
    rows(List.of(), List.of(row("a1", "2026-11-06T10:00:00Z")));
    when(jdbc.update(anyString(), any(Object[].class))).thenReturn(1);
    service("", 1).scheduled();
    assertEquals(10, bodies.size());
  }

  @Test
  void disabledDoesNothingAndPropertiesAreValidated() {
    var off = new AuditForwardProperties(null, null, null, null, null, null);
    assertFalse(off.enabled());
    new AuditForwardService(jdbc, off, JsonMapper.builder().build()).scheduled();
    verifyNoInteractions(jdbc);
    var d = Duration.ofSeconds(1);
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditForwardProperties("http://x.example/a", null, null, null, null, false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditForwardProperties("ftp://x.example/a", null, null, null, null, true));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditForwardProperties("https://x.example", null, 0, d, d, false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditForwardProperties("https://x.example", null, 5, Duration.ZERO, d, false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditForwardProperties("https://x.example", null, 5, d, Duration.ofSeconds(-1), false));
    assertTrue(new AuditForwardProperties("https://x.example/a", "t", 5, d, d, false).enabled());
  }
}
