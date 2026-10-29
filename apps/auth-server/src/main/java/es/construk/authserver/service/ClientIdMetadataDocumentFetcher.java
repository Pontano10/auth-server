package es.construk.authserver.service;

import java.io.IOException;
import java.net.URI;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.config.TlsConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.util.Timeout;
import org.springframework.stereotype.Service;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

/** Fetches allowlisted OAuth client metadata over HTTPS with pinned public DNS and bounded input. */
@Service
public class ClientIdMetadataDocumentFetcher {
  private static final int MAX_DOCUMENT_BYTES = 16 * 1024;
  private final ObjectMapper json =
      JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

  public JsonNode fetch(URI uri) {
    var addresses = SectorIdentifierDocumentFetcher.resolvePublicAddresses(uri);
    var dns = SectorIdentifierDocumentFetcher.pinnedDnsResolver(uri, addresses);
    var manager =
        PoolingHttpClientConnectionManagerBuilder.create()
            .setDnsResolver(dns)
            .setDefaultTlsConfig(
                TlsConfig.custom().setHandshakeTimeout(Timeout.ofSeconds(3)).build())
            .setTlsSocketStrategy(ClientTlsStrategyBuilder.create().buildClassic())
            .setDefaultConnectionConfig(
                ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.ofSeconds(3))
                    .setSocketTimeout(Timeout.ofSeconds(4))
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
                    .setResponseTimeout(Timeout.ofSeconds(4))
                    .build())
            .build()) {
      var request = new org.apache.hc.client5.http.classic.methods.HttpGet(uri);
      request.setHeader("Accept", "application/json");
      try (var response = client.executeOpen(null, request, null)) {
        return parseResponse(
            response.getCode(),
            response.getFirstHeader("Content-Type"),
            response.getFirstHeader("Content-Encoding"),
            response.getEntity());
      }
    } catch (IOException | RuntimeException exception) {
      throw invalidDocument(exception);
    }
  }

  JsonNode parseResponse(int status, Header contentType, Header contentEncoding, HttpEntity entity)
      throws IOException {
    if (status != 200 || entity == null) throw invalidDocument(null);
    return parseDocument(
        contentType == null ? null : contentType.getValue(),
        contentEncoding == null ? null : contentEncoding.getValue(),
        entity.getContentLength(),
        entity.getContent());
  }

  JsonNode parseDocument(String contentType, String contentEncoding, long contentLength, java.io.InputStream body)
      throws IOException {
    if (body == null
        || contentType == null
        || !contentType.split(";", 2)[0].trim().equalsIgnoreCase("application/json")
        || contentEncoding != null
        || contentLength > MAX_DOCUMENT_BYTES) {
      throw invalidDocument(null);
    }
    try (var content = body) {
      byte[] bytes = content.readNBytes(MAX_DOCUMENT_BYTES + 1);
      if (bytes.length > MAX_DOCUMENT_BYTES) throw invalidDocument(null);
      JsonNode document = json.readTree(bytes);
      if (document == null || !document.isObject()) throw invalidDocument(null);
      return document;
    } catch (RuntimeException exception) {
      throw invalidDocument(exception);
    }
  }

  private static IllegalArgumentException invalidDocument(Throwable cause) {
    return cause == null
        ? new IllegalArgumentException("Invalid client_id metadata document")
        : new IllegalArgumentException("Invalid client_id metadata document", cause);
  }
}
