package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class BreachedPasswordCheckerTest {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  private static final String BODY =
      "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
          + "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n"
          + "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2";

  @Test
  void sendsOnlyTheFiveCharacterPrefixAndFlagsAMatch() {
    var seen = new AtomicReference<String>();
    var checker =
        new BreachedPasswordChecker(
            true,
            prefix -> {
              seen.set(prefix);
              return "5BAA6".equals(prefix) ? BODY : "";
            });
    assertTrue(checker.isBreached("password"));
    assertEquals("5BAA6", seen.get());
    assertFalse(checker.isBreached("not-in-any-breach-list-1!"));
  }

  @Test
  void httpRangeRequestSendsOnlyTheFiveCharacterHashPrefixAndEnablesPadding() throws Exception {
    var requestPath = new AtomicReference<String>();
    var paddingHeader = new AtomicReference<String>();
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/",
        exchange -> {
          requestPath.set(exchange.getRequestURI().getRawPath());
          paddingHeader.set(exchange.getRequestHeaders().getFirst("Add-Padding"));
          byte[] response = BODY.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          try (var body = exchange.getResponseBody()) {
            body.write(response);
          }
        });
    server.start();
    try {
      var checker =
          new BreachedPasswordChecker(
              "hibp",
              "http://127.0.0.1:" + server.getAddress().getPort() + "/range/",
              2_000);

      assertTrue(checker.isBreached("password"));
      assertEquals("/range/5BAA6", requestPath.get());
      assertEquals("true", paddingHeader.get());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void ignoresPaddingEntriesWithAZeroCount() {
    var checker =
        new BreachedPasswordChecker(true, prefix -> "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0");
    assertFalse(checker.isBreached("password"));
  }

  @Test
  void failsOpenWhenTheServiceIsUnavailable() {
    assertFalse(new BreachedPasswordChecker(true, prefix -> null).isBreached("password"));
    assertFalse(
        new BreachedPasswordChecker(
                true,
                prefix -> {
                  throw new IllegalStateException("down");
                })
            .isBreached("password"));
  }

  @Test
  void disabledModeNeverLooksAnythingUp() {
    var checker = new BreachedPasswordChecker(false, prefix -> fail("no lookup expected"));
    assertFalse(checker.isBreached("password"));
    assertFalse(BreachedPasswordChecker.disabled().isBreached("password"));
    assertFalse(new BreachedPasswordChecker(true, prefix -> BODY).isBreached(""));
    assertFalse(new BreachedPasswordChecker(true, prefix -> BODY).isBreached(null));
  }

  @Test
  void springConstructorReadsTheModeAndFailsOpenWithoutNetwork() {
    var off = new BreachedPasswordChecker("off", "http://127.0.0.1:9/", 200);
    assertFalse(off.isBreached("password"));
    var on = new BreachedPasswordChecker("hibp", "http://127.0.0.1:9/", 200);
    assertFalse(on.isBreached("password"));
  }
}
