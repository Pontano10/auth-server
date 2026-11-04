package es.construk.authserver.bff;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * HTTP transport of the BFF towards the OP. The BFF talks to the OP only over HTTP, like an
 * external RP (ADR 0018): no calls into OP services, repositories or sessions.
 */
@Component
public class BffHttp {
  static final int MAX_BODY_BYTES = 64 * 1024;
  static final Duration TIMEOUT = Duration.ofSeconds(15);
  static final Duration COORDINATE_CARD_TIMEOUT = Duration.ofSeconds(60);

  /** Status and body of an OP response; bodies over {@link #MAX_BODY_BYTES} are rejected. */
  public record Response(int status, String body, Map<String, List<String>> headers) {
    public Response {
      headers =
          headers.entrySet().stream()
              .collect(
                  Collectors.toUnmodifiableMap(
                      Map.Entry::getKey, entry -> List.copyOf(entry.getValue())));
    }
  }

  private final HttpClient client =
      HttpClient.newBuilder()
          .connectTimeout(Duration.ofSeconds(5))
          .followRedirects(HttpClient.Redirect.NEVER)
          .build();

  public Response get(URI uri) throws IOException {
    return send(HttpRequest.newBuilder(uri).GET().header("Accept", "application/json"));
  }

  /** GET with a bearer access token (the OP UserInfo endpoint). */
  public Response getWithBearer(URI uri, String accessToken) throws IOException {
    return send(
        HttpRequest.newBuilder(uri)
            .GET()
            .header("Accept", "application/json")
            .header("Authorization", "Bearer " + accessToken));
  }

  /** Form POST with HTTP Basic client authentication (client_secret_basic). */
  public Response postForm(URI uri, String basicAuthorization, String form) throws IOException {
    return send(
        HttpRequest.newBuilder(uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .header("Authorization", basicAuthorization)
            .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8)));
  }

  /** Arbitrary request built by the caller (the bounded API proxy). */
  public Response send(HttpRequest.Builder request) throws IOException {
    return send(request, TIMEOUT);
  }

  /** Bounded override for the memory-hard, one-time coordinate-card issuance operation. */
  public Response send(HttpRequest.Builder request, Duration timeout) throws IOException {
    try {
      HttpResponse<byte[]> response =
          client.send(
              request.timeout(timeout).build(),
              info -> HttpResponse.BodySubscribers.limiting(
                  HttpResponse.BodySubscribers.ofByteArray(), MAX_BODY_BYTES));
      byte[] body = response.body();
      if (body != null && body.length > MAX_BODY_BYTES)
        throw new IOException("OP response too large");
      return new Response(
          response.statusCode(),
          body == null ? "" : new String(body, StandardCharsets.UTF_8),
          response.headers().map());
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new IOException("Interrupted", ex);
    }
  }
}
