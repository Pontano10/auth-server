package es.construk.authserver.ops;

import io.micrometer.core.instrument.Metrics;

/**
 * Security counters for alerting. Every tag comes from a fixed set (factor kind, outcome, grant
 * type, limited endpoint), never from a user, client, token or address, so series stay bounded.
 */
public final class AuthMetrics {
  private AuthMetrics() {}

  /** One login factor check; {@code reason} "LOCKED" marks the attempt that locks the account. */
  public static void factor(String kind, boolean ok, String reason) {
    String outcome = ok ? "success" : "LOCKED".equals(reason) ? "locked" : "failure";
    Metrics.counter("auth.login.factor", "factor", bounded(kind), "outcome", outcome).increment();
  }

  public static void tokenIssued(String grantType) {
    Metrics.counter("auth.tokens.issued", "grant_type", grantType).increment();
  }

  public static void refreshReuse() {
    Metrics.counter("auth.refresh.reuse").increment();
  }

  public static void rateLimited(String endpoint) {
    Metrics.counter("auth.rate.limited", "endpoint", endpoint).increment();
  }

  /** A request refused by the CORS filter; {@code opaque} when the browser sent "Origin: null". */
  public static void corsRejected(boolean opaque) {
    Metrics.counter("auth.cors.rejected", "origin", opaque ? "null" : "other").increment();
  }

  public static void outboxHandlerFailure() {
    Metrics.counter("auth.outbox.handler.failures").increment();
  }

  private static String bounded(String kind) {
    return switch (kind == null ? "" : kind) {
      case "PASSWORD", "MFA", "RESEND", "UNLOCK" -> kind;
      default -> "OTHER";
    };
  }
}
