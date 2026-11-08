package es.construk.authserver.ops;

import io.micrometer.core.instrument.Metrics;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

/**
 * P2.4: sends audit rows, oldest first, to an external collector. Delivery is at-least-once: the
 * cursor (created_at, id) moves only after the collector answers 2xx, so a failure or a restart
 * repeats the batch and the collector deduplicates on {@code id}. Rows younger than
 * {@code settle} wait, because a slower transaction may still commit an older timestamp.
 */
@Slf4j
@Service
public class AuditForwardService {
  static final String CURSOR = "siem";
  private static final int MAX_BATCHES_PER_RUN = 10;

  private final JdbcTemplate jdbc;
  private final AuditForwardProperties props;
  private final ObjectMapper mapper;
  private final HttpClient http;
  private final Clock clock;

  @Autowired
  public AuditForwardService(
      JdbcTemplate jdbc, AuditForwardProperties props, ObjectMapper mapper) {
    this(
        jdbc,
        props,
        mapper,
        HttpClient.newBuilder()
            .connectTimeout(props.timeout())
            .followRedirects(HttpClient.Redirect.NEVER)
            .build(),
        Clock.systemUTC());
  }

  AuditForwardService(
      JdbcTemplate jdbc,
      AuditForwardProperties props,
      ObjectMapper mapper,
      HttpClient http,
      Clock clock) {
    this.jdbc = jdbc;
    this.props = props;
    this.mapper = mapper;
    this.http = http;
    this.clock = clock;
    // Registered up front so the series exist (at zero) for rate and increase alerts.
    Metrics.counter("auth.audit.forward.failures");
    Metrics.counter("auth.audit.forward.sent");
  }

  @Scheduled(
      initialDelayString = "${audit.forward.initial-delay:PT1M}",
      fixedDelayString = "${audit.forward.interval:PT30S}")
  public void scheduled() {
    if (!props.enabled()) return;
    try {
      for (int i = 0; i < MAX_BATCHES_PER_RUN; i++) {
        if (forwardBatch() < props.batchSize()) return;
      }
    } catch (Exception ex) {
      Metrics.counter("auth.audit.forward.failures").increment();
      // Only the class: the message could carry the collector URL or a response body.
      log.warn("Audit forwarding failed ({})", ex.getClass().getSimpleName());
    }
  }

  /** Sends one batch and returns how many events were delivered (0 when nothing is pending). */
  int forwardBatch() throws IOException, InterruptedException {
    Instant lastAt = Instant.EPOCH;
    String lastId = "";
    List<Map<String, Object>> cursor =
        jdbc.queryForList(
            "SELECT last_created_at, last_id FROM audit_forward_cursor WHERE name = ?", CURSOR);
    if (!cursor.isEmpty()) {
      lastAt = ((Timestamp) cursor.get(0).get("last_created_at")).toInstant();
      lastId = (String) cursor.get(0).get("last_id");
    }
    Timestamp from = Timestamp.from(lastAt);
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "SELECT id, created_at, actor, action, target_type, target_id, app_code, details,"
                + " request_id FROM audit_log WHERE (created_at > ? OR (created_at = ? AND id > ?))"
                + " AND created_at < ? ORDER BY created_at, id LIMIT ?",
            from,
            from,
            lastId,
            Timestamp.from(clock.instant().minus(props.settle())),
            props.batchSize());
    if (rows.isEmpty()) return 0;

    List<Map<String, Object>> events = new ArrayList<>(rows.size());
    for (Map<String, Object> row : rows) {
      Map<String, Object> event = new LinkedHashMap<>();
      event.put("id", row.get("id"));
      event.put("time", ((Timestamp) row.get("created_at")).toInstant().toString());
      event.put("actor", row.get("actor"));
      event.put("action", row.get("action"));
      event.put("targetType", row.get("target_type"));
      event.put("targetId", row.get("target_id"));
      event.put("appCode", row.get("app_code"));
      event.put("details", row.get("details"));
      event.put("requestId", row.get("request_id"));
      events.add(event);
    }
    String body = mapper.writeValueAsString(Map.of("source", "auth-server", "events", events));
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(props.url()))
            .timeout(props.timeout())
            .header("Content-Type", "application/json");
    if (!props.token().isEmpty()) request.header("Authorization", "Bearer " + props.token());
    HttpResponse<Void> response =
        http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
            HttpResponse.BodyHandlers.discarding());
    if (response.statusCode() / 100 != 2)
      throw new IOException("collector answered HTTP " + response.statusCode());

    Map<String, Object> last = rows.get(rows.size() - 1);
    Timestamp at = (Timestamp) last.get("created_at");
    String id = (String) last.get("id");
    int updated =
        jdbc.update(
            "UPDATE audit_forward_cursor SET last_created_at = ?, last_id = ? WHERE name = ?",
            at,
            id,
            CURSOR);
    if (updated == 0)
      jdbc.update(
          "INSERT INTO audit_forward_cursor (name, last_created_at, last_id) VALUES (?, ?, ?)",
          CURSOR,
          at,
          id);
    Metrics.counter("auth.audit.forward.sent").increment(rows.size());
    return rows.size();
  }
}
