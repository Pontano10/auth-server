package es.construk.authserver.controller;

import io.micrometer.core.instrument.Metrics;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Clock;
import java.util.Locale;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Content-Security-Policy violation reports (ASVS 3.4.7). Browsers post here because every page
 * carries {@code report-uri}. A report is untrusted input: only the directive and the origin of
 * the blocked resource are kept (never paths, queries or page content), the log is capped per
 * instance and minute and the counter {@code auth.csp.violations} always counts.
 */
@RestController
public class CspReportController {
  /** Metric tag values: a closed list, so made-up directives cannot create endless series. */
  static final java.util.Set<String> KNOWN_DIRECTIVES =
      java.util.Set.of(
          "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
          "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src",
          "object-src", "frame-src", "child-src", "worker-src", "manifest-src", "form-action",
          "frame-ancestors", "base-uri", "require-trusted-types-for", "trusted-types");

  public static final String REPORT_PATH = "/csp-report";
  static final int MAX_BODY_BYTES = 16 * 1024;
  static final int MAX_LINES_PER_MINUTE = 30;
  private static final Logger log = LoggerFactory.getLogger(CspReportController.class);
  private static final Pattern DIRECTIVE = Pattern.compile("[a-z-]{1,40}");

  private final ObjectMapper json;
  private final Clock clock;
  private long window = -1;
  private int lines;

  @org.springframework.beans.factory.annotation.Autowired
  public CspReportController(ObjectMapper json) {
    this(json, Clock.systemUTC());
  }

  CspReportController(ObjectMapper json, Clock clock) {
    this.json = json;
    this.clock = clock;
  }

  @PostMapping(REPORT_PATH)
  public ResponseEntity<Void> report(HttpServletRequest request) throws IOException {
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(MAX_BODY_BYTES + 1);
    }
    if (body.length == 0 || body.length > MAX_BODY_BYTES) return ResponseEntity.noContent().build();
    JsonNode root;
    try {
      root = json.readTree(body);
    } catch (RuntimeException ex) {
      return ResponseEntity.noContent().build();
    }
    // Legacy report-uri: {"csp-report": {...}}; Reporting API: [{"type": "csp-violation", "body": {...}}].
    JsonNode report = root.path("csp-report");
    if (report.isMissingNode() && root.isArray() && !root.isEmpty()) report = root.get(0).path("body");
    if (!report.isObject()) return ResponseEntity.noContent().build();
    String directive =
        directive(
            text(report, "effective-directive", "effectiveDirective", "violated-directive"));
    Metrics.counter("auth.csp.violations", "directive", directive).increment();
    if (allowLine())
      log.warn(
          "csp_violation directive={} blocked={}",
          directive,
          origin(text(report, "blocked-uri", "blockedURL")));
    return ResponseEntity.noContent().build();
  }

  private static String text(JsonNode node, String... names) {
    for (String name : names) {
      JsonNode value = node.get(name);
      if (value != null && value.isTextual()) return value.asString();
    }
    return null;
  }

  /** First token of the directive if it is a known CSP directive; anything else is "other". */
  public static String directive(String value) {
    if (value == null) return "other";
    String first = value.trim().split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
    return KNOWN_DIRECTIVES.contains(first) ? first : "other";
  }

  /** Only the scheme and host of the blocked resource, or the CSP keyword (inline, eval…). */
  public static String origin(String value) {
    if (value == null || value.isBlank()) return "-";
    String v = value.trim();
    if (DIRECTIVE.matcher(v).matches()) return v;
    try {
      URI uri = URI.create(v);
      if (uri.getScheme() == null) return "other";
      String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
      if (uri.getHost() == null) return DIRECTIVE.matcher(scheme).matches() ? scheme : "other";
      return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT);
    } catch (IllegalArgumentException ex) {
      return "other";
    }
  }

  private synchronized boolean allowLine() {
    long minute = clock.millis() / 60_000;
    if (minute != window) {
      window = minute;
      lines = 0;
    }
    return lines++ < MAX_LINES_PER_MINUTE;
  }
}
