package es.construk.authserver.bff;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.*;

class BffHttpTest {
  private HttpServer server;
  private URI base;
  private final BffHttp http = new BffHttp();
  private final CountDownLatch releaseStreamingResponse = new CountDownLatch(1);

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/json",
        exchange -> {
          byte[] body = ("{\"auth\":\"" + exchange.getRequestHeaders().getFirst("Authorization")
              + "\",\"method\":\"" + exchange.getRequestMethod() + "\",\"body\":\""
              + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)
              + "\"}").getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.createContext(
        "/big",
        exchange -> {
          byte[] body = new byte[BffHttp.MAX_BODY_BYTES + 1];
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.createContext(
        "/limit",
        exchange -> {
          byte[] body = new byte[BffHttp.MAX_BODY_BYTES];
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.createContext(
        "/stream-big",
        exchange -> {
          try {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write(new byte[BffHttp.MAX_BODY_BYTES + 1]);
            exchange.getResponseBody().flush();
            releaseStreamingResponse.await(10, TimeUnit.SECONDS);
          } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
          } catch (IOException ignored) {
            // The client may cancel the oversized response while it is being written.
          } finally {
            exchange.close();
          }
        });
    server.createContext(
        "/redirect",
        exchange -> {
          exchange.getResponseHeaders().add("Location", "https://evil.test/");
          exchange.sendResponseHeaders(302, -1);
          exchange.close();
        });
    server.start();
    base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
  }

  @AfterEach
  void stop() {
    releaseStreamingResponse.countDown();
    server.stop(0);
  }

  @Test
  void getAndFormPostReachTheOp() throws IOException {
    var get = http.get(base.resolve("/json"));
    assertEquals(200, get.status());
    assertTrue(get.body().contains("\"method\":\"GET\""));
    var bearer = http.getWithBearer(base.resolve("/json"), "at-1");
    assertTrue(bearer.body().contains("\"auth\":\"Bearer at-1\""));
    String basic = "Basic " + Base64.getEncoder().encodeToString("a:b".getBytes());
    var post = http.postForm(base.resolve("/json"), basic, "x=1");
    assertTrue(post.body().contains(basic) && post.body().contains("x=1"), post.body());
  }

  @Test
  void redirectsAreNotFollowedAndLargeBodiesRejected() throws IOException {
    var redirect = http.get(base.resolve("/redirect"));
    assertEquals(302, redirect.status());
    assertThrows(IOException.class, () -> http.get(base.resolve("/big")));
  }

  @Test
  void responseLimitIsEnforcedBeforeTheServerFinishesStreaming() throws IOException {
    assertEquals(BffHttp.MAX_BODY_BYTES, http.get(base.resolve("/limit")).body().length());
    assertTimeoutPreemptively(java.time.Duration.ofSeconds(5), () ->
        assertThrows(IOException.class, () -> http.get(base.resolve("/stream-big"))));
  }

  @Test
  void responseHeadersAreDefensivelyCopiedAndUnmodifiable() {
    var contentTypes = new ArrayList<>(List.of("application/json"));
    var source = new HashMap<String, List<String>>();
    source.put("content-type", contentTypes);

    var response = new BffHttp.Response(200, "{}", source);
    contentTypes.add("text/plain");
    source.put("cache-control", List.of("no-store"));

    assertEquals(Map.of("content-type", List.of("application/json")), response.headers());
    assertThrows(
        UnsupportedOperationException.class,
        () -> response.headers().put("cache-control", List.of("public")));
    assertThrows(
        UnsupportedOperationException.class,
        () -> response.headers().get("content-type").add("text/plain"));
  }
}
