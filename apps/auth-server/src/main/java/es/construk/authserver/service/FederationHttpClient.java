package es.construk.authserver.service;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.stream.Collectors;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.config.TlsConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.springframework.stereotype.Service;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * Talks to external identity providers: public HTTPS addresses only (pinned DNS result), no
 * redirects, short timeouts and a small bounded JSON response.
 */
@Service
public class FederationHttpClient implements FederationHttp {
  private static final int MAX_BYTES = 128 * 1024;
  private static final TypeReference<Map<String, Object>> OBJECT = new TypeReference<>() {};

  private final ObjectMapper json;

  public FederationHttpClient(ObjectMapper json) {
    this.json = json;
  }

  @Override
  public Map<String, Object> getJson(URI uri) {
    return execute(uri, new HttpGet(uri));
  }

  @Override
  public Map<String, Object> postForm(
      URI uri, Map<String, String> form, String user, String password) {
    var request = new HttpPost(uri);
    String body =
        form.entrySet().stream()
            .map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
            .collect(Collectors.joining("&"));
    request.setEntity(new StringEntity(body, ContentType.APPLICATION_FORM_URLENCODED));
    String basic = encode(user) + ":" + encode(password);
    request.setHeader(
        "Authorization",
        "Basic " + Base64.getEncoder().encodeToString(basic.getBytes(StandardCharsets.UTF_8)));
    return execute(uri, request);
  }

  private Map<String, Object> execute(URI uri, HttpUriRequestBase request) {
    var addresses = SectorIdentifierDocumentFetcher.resolvePublicAddresses(uri);
    var manager =
        PoolingHttpClientConnectionManagerBuilder.create()
            .setDnsResolver(SectorIdentifierDocumentFetcher.pinnedDnsResolver(uri, addresses))
            .setDefaultTlsConfig(
                TlsConfig.custom().setHandshakeTimeout(Timeout.ofSeconds(4)).build())
            .setTlsSocketStrategy(ClientTlsStrategyBuilder.create().buildClassic())
            .setDefaultConnectionConfig(
                ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.ofSeconds(4))
                    .setSocketTimeout(Timeout.ofSeconds(6))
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
                    .setResponseTimeout(Timeout.ofSeconds(6))
                    .build())
            .build()) {
      request.setHeader("Accept", "application/json");
      try (var response = client.executeOpen(null, request, null)) {
        var entity = response.getEntity();
        return parse(
            response.getCode(),
            header(response, "Content-Type"),
            header(response, "Content-Encoding"),
            java.util.Optional.ofNullable(entity).map(e -> e.getContentLength()).orElse(-1L),
            entity == null ? null : entity.getContent());
      }
    } catch (IOException | RuntimeException ex) {
      throw ex instanceof IllegalArgumentException argument
          ? argument
          : new IllegalArgumentException("Provider request failed", ex);
    }
  }

  private static String header(org.apache.hc.core5.http.HttpMessage message, String name) {
    return java.util.Optional.ofNullable(message.getFirstHeader(name))
        .map(h -> h.getValue())
        .orElse(null);
  }

  Map<String, Object> parse(
      int status, String contentType, String contentEncoding, long length, java.io.InputStream body)
      throws IOException {
    if (status != 200
        || body == null
        || length > MAX_BYTES
        || contentEncoding != null
        || contentType == null
        || !contentType.split(";", 2)[0].trim().equalsIgnoreCase("application/json"))
      throw new IllegalArgumentException("Unusable provider response");
    try (body) {
      byte[] bytes = body.readNBytes(MAX_BYTES + 1);
      if (bytes.length > MAX_BYTES) throw new IllegalArgumentException("Response too large");
      return json.readValue(bytes, OBJECT);
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
