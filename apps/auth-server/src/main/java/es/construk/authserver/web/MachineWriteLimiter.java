package es.construk.authserver.web;

import java.time.Duration;
import java.util.function.Supplier;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Write budget of the machine administration API (P2.18, DA-10; P2.23): per machine client, app
 * and minute, shared by every write operation. Charged after authorization, so nobody can spend
 * another client's budget. The default (60) fits a backoffice; a bulk import can raise it with
 * {@code AUTH_MACHINE_ADMIN_WRITES_PER_MINUTE}.
 */
@Component
@RequiredArgsConstructor
public class MachineWriteLimiter {
  private final RateLimitStore limits;
  private final SharedStateKeyHasher hasher;

  @Value("${auth.machine-admin.writes-per-minute:60}")
  private int perMinute = 60;

  public <T> ResponseEntity<T> run(
      Authentication auth, String appCode, Supplier<ResponseEntity<T>> operation) {
    var decision =
        limits.check(
            hasher.rateLimitKey("machine-admin:" + auth.getName() + ":" + appCode),
            Math.max(1, perMinute),
            Duration.ofMinutes(1));
    if (!decision.allowed()) {
      es.construk.authserver.ops.AuthMetrics.rateLimited("/provision/apps/users");
      return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
          .header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, decision.retryAfterSeconds())))
          .build();
    }
    return operation.get();
  }
}
