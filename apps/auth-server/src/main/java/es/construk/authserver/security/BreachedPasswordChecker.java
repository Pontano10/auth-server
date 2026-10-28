package es.construk.authserver.security;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Rejects passwords that appear in public breaches (NIST SP 800-63B 5.1.1.2, ASVS 6.2.4).
 *
 * <p>Uses the Have I Been Pwned range API: only the first five hex characters of the SHA-1 leave
 * the server, never the password. If the service cannot be reached the check passes, because
 * blocking every password change during an outage would be worse than skipping one lookup.
 */
@Slf4j
@Component
public class BreachedPasswordChecker {
  private final boolean enabled;
  private final Function<String, String> rangeLookup;

  @Autowired
  public BreachedPasswordChecker(
      @Value("${identity.password.breach-check.mode:off}") String mode,
      @Value("${identity.password.breach-check.url:https://api.pwnedpasswords.com/range/}")
          String url,
      @Value("${identity.password.breach-check.timeout-ms:2000}") long timeoutMs) {
    this(
        "hibp".equalsIgnoreCase(mode),
        new HttpLookup(url, Duration.ofMillis(timeoutMs))::fetch);
  }

  public BreachedPasswordChecker(boolean enabled, Function<String, String> rangeLookup) {
    this.enabled = enabled;
    this.rangeLookup = rangeLookup;
  }

  public static BreachedPasswordChecker disabled() {
    return new BreachedPasswordChecker(false, prefix -> null);
  }

  public boolean isBreached(String password) {
    if (!enabled || password == null || password.isEmpty()) return false;
    try {
      String hash = sha1(password);
      String body = rangeLookup.apply(hash.substring(0, 5));
      if (body == null) return false;
      String suffix = hash.substring(5);
      for (String line : body.split("\\r?\\n")) {
        int colon = line.indexOf(':');
        if (colon != 35 || !line.regionMatches(true, 0, suffix, 0, 35)) continue;
        // Padded entries carry a zero count and are not real matches.
        return !"0".equals(line.substring(colon + 1).strip());
      }
      return false;
    } catch (RuntimeException e) {
      log.warn("Breached-password lookup failed; allowing the password");
      return false;
    }
  }

  static String sha1(String value) {
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-1").digest(value.getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().withUpperCase().formatHex(digest).toUpperCase(Locale.ROOT);
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static final class HttpLookup {
    private final String base;
    private final Duration timeout;
    private final HttpClient client;

    HttpLookup(String base, Duration timeout) {
      this.base = base;
      this.timeout = timeout;
      this.client = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    String fetch(String prefix) {
      try {
        var request =
            HttpRequest.newBuilder(URI.create(base + prefix))
                .timeout(timeout)
                .header("Add-Padding", "true")
                .header("User-Agent", "auth-server-password-check")
                .GET()
                .build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        return response.statusCode() == 200 ? response.body() : null;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return null;
      } catch (java.io.IOException | RuntimeException e) {
        return null;
      }
    }
  }
}
