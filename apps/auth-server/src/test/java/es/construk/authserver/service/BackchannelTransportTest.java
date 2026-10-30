package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.*;
import es.construk.authserver.config.BackchannelProperties;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

class BackchannelTransportTest {
  @TempDir static Path directory;
  static SSLContext tls;

  @BeforeAll
  static void certificate() throws Exception {
    String password = UUID.randomUUID().toString();
    Path store = directory.resolve("fixture.p12");
    var command =
        new ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
            "-genkeypair",
            "-alias",
            "rp",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-dname",
            "CN=rp.invalid",
            "-ext",
            "SAN=dns:rp.invalid",
            "-validity",
            "1",
            "-storetype",
            "PKCS12",
            "-keystore",
            store.toString(),
            "-storepass:env",
            "AUTH_TEST_TLS_PASSWORD",
            "-noprompt");
    command.environment().put("AUTH_TEST_TLS_PASSWORD", password);
    var process =
        command
            .redirectErrorStream(true)
            .redirectOutput(directory.resolve("keytool.log").toFile())
            .start();
    assertTrue(process.waitFor(30, TimeUnit.SECONDS));
    assertEquals(0, process.exitValue());
    var keys = KeyStore.getInstance("PKCS12");
    try (var input = Files.newInputStream(store)) {
      keys.load(input, password.toCharArray());
    }
    var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    km.init(keys, password.toCharArray());
    var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tm.init(keys);
    tls = SSLContext.getInstance("TLS");
    tls.init(km.getKeyManagers(), tm.getTrustManagers(), null);
  }

  @Test
  void realHttpsUsesPinnedAddressChecksHostnamePreservesQueryAndNeverFollowsRedirects()
      throws Exception {
    var server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var executor = Executors.newVirtualThreadPerTaskExecutor();
    server.setExecutor(executor);
    server.setHttpsConfigurator(new HttpsConfigurator(tls));
    var requests = new AtomicInteger();
    var status = new AtomicInteger(200);
    var body = new AtomicReference<String>();
    var query = new AtomicReference<String>();
    var cookie = new AtomicReference<String>();
    var release = new CountDownLatch(1);
    server.createContext(
        "/logout",
        exchange -> {
          requests.incrementAndGet();
          query.set(exchange.getRequestURI().getRawQuery());
          body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          cookie.set(exchange.getRequestHeaders().getFirst("Cookie"));
          assertEquals("POST", exchange.getRequestMethod());
          assertTrue(
              exchange
                  .getRequestHeaders()
                  .getFirst("Content-Type")
                  .startsWith("application/x-www-form-urlencoded"));
          exchange.getResponseHeaders().add("Location", "https://metadata.invalid/latest");
          exchange.sendResponseHeaders(status.get(), 0);
          // Since JDK 25 HttpServer buffers the headers until the body is written.
          exchange.getResponseBody().flush();
          try {
            release.await(10, TimeUnit.SECONDS);
          } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
          }
          exchange.close();
        });
    server.start();
    int port = server.getAddress().getPort();
    String origin = "https://rp.invalid:" + port;
    var properties = new BackchannelProperties();
    properties.setDestinations(
        Map.of(
            origin,
            List.of("127.0.0.2", "127.0.0.1"),
            "https://wrong.invalid:" + port,
            List.of("127.0.0.1")));
    var policy = new BackchannelDestinationPolicy(properties);
    policy.validateConfiguration();
    var client = new BackchannelHttpClient(policy);
    try {
      assertTimeoutPreemptively(
          Duration.ofSeconds(3),
          () -> assertEquals(200, client.post(origin + "/logout?tenant=a%26b", "a+b=c", tls)));
      assertEquals("tenant=a%26b", query.get());
      assertEquals("logout_token=a%2Bb%3Dc", body.get());
      assertNull(cookie.get());
      status.set(302);
      assertEquals(302, client.post(origin + "/logout", "token", tls));
      assertEquals(2, requests.get());
      assertThrows(
          SSLException.class,
          () -> client.post("https://wrong.invalid:" + port + "/logout", "token", tls));
      assertThrows(SSLException.class, () -> client.post(origin + "/logout", "token"));
      assertThrows(
          IllegalArgumentException.class,
          () -> client.post("https://metadata.invalid/latest", "token", tls));
      assertEquals(2, requests.get());
    } finally {
      release.countDown();
      server.stop(0);
      executor.close();
    }
    assertThrows(IOException.class, () -> client.post(origin + "/logout", "token", tls));
    client.stop();
  }

  @Test
  void absoluteDeadlineSurvivesShutdownAndStopsTricklingResponseHeadersBeforeLeaseExpiry()
      throws Exception {
    try (var server =
            (SSLServerSocket)
                tls.getServerSocketFactory()
                    .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        var executor = Executors.newVirtualThreadPerTaskExecutor()) {
      var properties = new BackchannelProperties();
      String origin = "https://rp.invalid:" + server.getLocalPort();
      properties.setDestinations(Map.of(origin, List.of("127.0.0.1")));
      var client = new BackchannelHttpClient(new BackchannelDestinationPolicy(properties), 1);
      var slow =
          executor.submit(
              () -> {
                try (var socket = (SSLSocket) server.accept()) {
                  socket.startHandshake();
                  var input =
                      new BufferedReader(
                          new InputStreamReader(
                              socket.getInputStream(), StandardCharsets.US_ASCII));
                  while (!Objects.requireNonNull(input.readLine()).isEmpty()) {}
                  var output = socket.getOutputStream();
                  client.stop();
                  output.write("HTTP/1.1 200 OK\r\nX-Slow: ".getBytes(StandardCharsets.US_ASCII));
                  output.flush();
                  for (int i = 0; i < 40; i++) {
                    output.write('x');
                    output.flush();
                    Thread.sleep(100);
                  }
                } catch (IOException ex) {
                  /* Expected peer cancellation. */
                } catch (InterruptedException ex) {
                  Thread.currentThread().interrupt();
                }
              });
      try {
        assertTimeoutPreemptively(
            Duration.ofSeconds(3),
            () ->
                assertThrows(
                    IOException.class, () -> client.post(origin + "/logout", "token", tls)));
      } finally {
        client.stop();
        slow.cancel(true);
      }
    }
  }

  @Test
  void destinationPolicySnapshotsMutableConfiguration() {
    String origin = "https://rp.example";
    var addresses = new ArrayList<>(List.of("192.0.2.1"));
    var configuredDestinations = new LinkedHashMap<String, List<String>>();
    configuredDestinations.put(origin, addresses);
    var properties = new BackchannelProperties();
    properties.setDestinations(configuredDestinations);

    var policy = new BackchannelDestinationPolicy(properties);

    addresses.set(0, "198.51.100.7");
    configuredDestinations.remove(origin);
    configuredDestinations.put("https://attacker.example", List.of("203.0.113.9"));
    policy.validateConfiguration();

    assertDoesNotThrow(() -> policy.validate(origin + "/logout"));
    assertEquals(
        "192.0.2.1",
        policy.destination(origin + "/logout").addresses().getFirst().getHostAddress());
    assertThrows(
        IllegalArgumentException.class,
        () -> policy.validate("https://attacker.example/logout"));
  }

  @Test
  void registrationCannotSupplyNetworkExceptionsOrAlternateUriSyntax() {
    var properties = new BackchannelProperties();
    properties.setDestinations(Map.of("https://rp.example", List.of("192.0.2.1")));
    var policy = new BackchannelDestinationPolicy(properties);
    policy.validateConfiguration();
    policy.validate("https://rp.example/logout?tenant=a");
    policy.validate("https://RP.EXAMPLE:443/logout");
    for (String uri :
        List.of(
            "http://rp.example/logout",
            "https://rp.example@127.0.0.1/",
            "https://rp.example/#fragment",
            "https://rp.example.evil/",
            "https://127.0.0.1/",
            "https://rp.example:0/logout",
            "https://rp.example:65536/",
            "https://rp.example/\n",
            "https://rp.example/" + "a".repeat(512),
            "//rp.example/logout",
            "https:/logout"))
      assertThrows(IllegalArgumentException.class, () -> policy.validate(uri), uri);
    assertThrows(IllegalArgumentException.class, () -> policy.validate(null));
    for (String address :
        List.of("metadata.invalid", "0.0.0.0", "ff02::1", "224.0.0.1", "fe80::1%1")) {
      properties.setDestinations(Map.of("https://rp.example", List.of(address)));
      var invalidPolicy = new BackchannelDestinationPolicy(properties);
      assertThrows(IllegalArgumentException.class, invalidPolicy::validateConfiguration, address);
    }
    for (String origin :
        List.of(
            "https://rp.example/",
            "https://rp.example?x=1",
            "https://rp.example:443",
            "https://RP.EXAMPLE")) {
      properties.setDestinations(Map.of(origin, List.of("192.0.2.1")));
      var invalidPolicy = new BackchannelDestinationPolicy(properties);
      assertThrows(IllegalArgumentException.class, invalidPolicy::validateConfiguration, origin);
    }
    properties.setDestinations(Map.of("https://rp.example", List.of()));
    var emptyPolicy = new BackchannelDestinationPolicy(properties);
    assertThrows(IllegalArgumentException.class, emptyPolicy::validateConfiguration);
    properties.setDestinations(Map.of("https://rp.example", List.of("2001:db8::1")));
    var validPolicy = new BackchannelDestinationPolicy(properties);
    validPolicy.validateConfiguration();
    assertNotNull(validPolicy.destination("https://rp.example/logout").addresses().getFirst());
  }
}
