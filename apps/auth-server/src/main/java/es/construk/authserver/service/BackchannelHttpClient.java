package es.construk.authserver.service;

import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import javax.net.ssl.SSLContext;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.config.TlsConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.util.Timeout;
import org.springframework.stereotype.Service;

@Service
public class BackchannelHttpClient {
  private final BackchannelDestinationPolicy policy;
  private final ScheduledThreadPoolExecutor deadlines;
  private final int deadlineSeconds;

  @org.springframework.beans.factory.annotation.Autowired
  public BackchannelHttpClient(BackchannelDestinationPolicy policy) {
    this(policy, 45);
  }

  BackchannelHttpClient(BackchannelDestinationPolicy policy, int deadlineSeconds) {
    this.policy = policy;
    this.deadlineSeconds = deadlineSeconds;
    this.deadlines =
        new ScheduledThreadPoolExecutor(
            1,
            runnable -> {
              var thread = new Thread(runnable, "backchannel-deadline");
              thread.setDaemon(true);
              return thread;
            });
    deadlines.setRemoveOnCancelPolicy(true);
  }

  @PreDestroy
  public void stop() {
    // Keep already scheduled cancellations alive while in-flight deliveries finish.
    deadlines.shutdown();
  }

  public int post(String uri, String token) throws IOException {
    return post(uri, token, null);
  }

  // Package-visible trust injection for a real HTTPS fixture; production uses the default trust
  // store.
  int post(String uri, String token, SSLContext trust) throws IOException {
    return execute(
        uri,
        trust,
        destination -> {
          var request = new HttpPost(destination.uri());
          request.setEntity(
              new StringEntity(
                  "logout_token=" + URLEncoder.encode(token, StandardCharsets.UTF_8),
                  ContentType.APPLICATION_FORM_URLENCODED));
          return request;
        });
  }

  /** Cuerpo JSON con cabeceras propias (webhooks de usuario, P2.14): misma política de destinos. */
  public int postJson(String uri, String body, java.util.Map<String, String> headers)
      throws IOException {
    return postJson(uri, body, headers, null);
  }

  int postJson(
      String uri, String body, java.util.Map<String, String> headers, SSLContext trust)
      throws IOException {
    return execute(
        uri,
        trust,
        destination -> {
          var request = new HttpPost(destination.uri());
          headers.forEach(request::setHeader);
          request.setEntity(new StringEntity(body, ContentType.APPLICATION_JSON));
          return request;
        });
  }

  private int execute(
      String uri,
      SSLContext trust,
      java.util.function.Function<BackchannelDestinationPolicy.Destination, HttpPost> factory)
      throws IOException {
    var destination = policy.destination(uri);
    var resolver =
        new DnsResolver() {
          public InetAddress[] resolve(String host) throws UnknownHostException {
            if (!destination.uri().getHost().equalsIgnoreCase(host))
              throw new UnknownHostException();
            return destination.addresses().toArray(InetAddress[]::new);
          }

          public String resolveCanonicalHostname(String host) throws UnknownHostException {
            resolve(host);
            return host;
          }
        };
    var tls = ClientTlsStrategyBuilder.create();
    if (trust != null) tls.setSslContext(trust);
    var manager =
        PoolingHttpClientConnectionManagerBuilder.create()
            .setDnsResolver(resolver)
            .setDefaultTlsConfig(
                TlsConfig.custom().setHandshakeTimeout(Timeout.ofSeconds(3)).build())
            .setTlsSocketStrategy(tls.buildClassic())
            .setDefaultConnectionConfig(
                ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.ofSeconds(3))
                    .setSocketTimeout(Timeout.ofSeconds(5))
                    .build())
            .build();
    try (var client =
        HttpClients.custom()
            .setConnectionManager(manager)
            .disableRedirectHandling()
            .disableAutomaticRetries()
            .disableCookieManagement()
            .disableContentCompression()
            .setDefaultRequestConfig(
                RequestConfig.custom()
                    .setConnectionRequestTimeout(Timeout.ofSeconds(1))
                    .setResponseTimeout(Timeout.ofSeconds(5))
                    .build())
            .build()) {
      var request = factory.apply(destination);
      // Do not consume an untrusted response body, even when it is infinite or compressed.
      var deadline = deadlines.schedule(() -> request.cancel(), deadlineSeconds, TimeUnit.SECONDS);
      try (var response = client.executeOpen(null, request, null)) {
        int code = response.getCode();
        manager.close(CloseMode.IMMEDIATE);
        response.setEntity(null);
        return code;
      } catch (IllegalStateException ex) {
        // A deadline cancellation that races the connection lease surfaces as a state error.
        throw new IOException("Back-channel delivery aborted", ex);
      } finally {
        deadline.cancel(false);
      }
    }
  }
}
