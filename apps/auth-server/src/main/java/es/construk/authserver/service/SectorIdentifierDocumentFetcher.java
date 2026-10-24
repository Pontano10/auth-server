package es.construk.authserver.service;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.List;
import org.apache.hc.client5.http.DnsResolver;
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
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/** Fetches the OIDC sector document with pinned public DNS results and bounded resources. */
@Service
public class SectorIdentifierDocumentFetcher {
  private static final int MAX_DOCUMENT_BYTES = 16 * 1024;
  private static final TypeReference<List<String>> URI_LIST = new TypeReference<>() {};

  private final ObjectMapper json;

  public SectorIdentifierDocumentFetcher(ObjectMapper json) {
    this.json = json;
  }

  public List<String> fetch(URI uri) {
    var addresses = resolvePublicAddresses(uri);
    var dns = pinnedDnsResolver(uri, addresses);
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
    } catch (IOException | RuntimeException ex) {
      throw translateFetchFailure(ex);
    }
  }

  static List<InetAddress> resolvePublicAddresses(URI uri) {
    if (uri == null
        || uri.toString().length() > 512
        || !"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.getRawFragment() != null
        || uri.getPort() == 0
        || uri.getPort() > 65535)
      throw invalidDocument(null);
    try {
      return validateResolvedAddresses(InetAddress.getAllByName(uri.getHost()));
    } catch (UnknownHostException ex) {
      throw invalidDocument(ex);
    }
  }

  static List<InetAddress> validateResolvedAddresses(InetAddress[] resolved) {
    if (resolved == null
        || resolved.length == 0
        || resolved.length > 16
        || Arrays.stream(resolved).anyMatch(address -> address == null || !isPublic(address)))
      throw invalidDocument(null);
    return List.of(resolved);
  }

  static DnsResolver pinnedDnsResolver(URI uri, List<InetAddress> addresses) {
    return new DnsResolver() {
      @Override
      public InetAddress[] resolve(String host) throws UnknownHostException {
        if (!uri.getHost().equalsIgnoreCase(host)) throw new UnknownHostException();
        return addresses.toArray(InetAddress[]::new);
      }

      @Override
      public String resolveCanonicalHostname(String host) throws UnknownHostException {
        resolve(host);
        return host;
      }
    };
  }

  static boolean isPublic(InetAddress address) {
    if (address instanceof Inet4Address) {
      byte[] b = address.getAddress();
      int a = Byte.toUnsignedInt(b[0]);
      int second = Byte.toUnsignedInt(b[1]);
      int third = Byte.toUnsignedInt(b[2]);
      return !(a == 0
          || a == 10
          || a == 100 && second >= 64 && second <= 127
          || a == 127
          || a == 169 && second == 254
          || a == 172 && second >= 16 && second <= 31
          || a == 192 && (second == 168 || second == 0 && (third == 0 || third == 2))
          || a == 192 && second == 88 && third == 99
          || a == 198 && (second == 18 || second == 19 || second == 51 && third == 100)
          || a == 203 && second == 0 && third == 113
          || a >= 224);
    }
    if (address instanceof Inet6Address) {
      byte[] b = address.getAddress();
      int first = Byte.toUnsignedInt(b[0]);
      int second = Byte.toUnsignedInt(b[1]);
      int third = Byte.toUnsignedInt(b[2]);
      int fourth = Byte.toUnsignedInt(b[3]);
      // Permit global unicast, excluding special-purpose, transition and documentation ranges.
      return (first & 0xe0) == 0x20
          && !(first == 0x20 && second == 0x01 && (third & 0xfe) == 0)
          && !(first == 0x20 && second == 0x01 && third == 0x0d && fourth == 0xb8)
          && !(first == 0x20 && second == 0x02)
          && !(first == 0x3f && second == 0xff && (third & 0xf0) == 0);
    }
    return false;
  }

  List<String> parseResponse(
      int status, Header contentType, Header contentEncoding, HttpEntity entity) throws IOException {
    return parseDocument(
        status,
        contentType == null ? null : contentType.getValue(),
        contentEncoding == null ? null : contentEncoding.getValue(),
        entity == null ? -1 : entity.getContentLength(),
        entity == null ? null : entity.getContent());
  }

  List<String> parseDocument(
      int status,
      String contentType,
      String contentEncoding,
      long contentLength,
      InputStream body)
      throws IOException {
    if (status != 200 || body == null) throw invalidDocument(null);
    if (contentType == null
        || !contentType.split(";", 2)[0].trim().equalsIgnoreCase("application/json"))
      throw invalidDocument(null);
    if (contentLength > MAX_DOCUMENT_BYTES || contentEncoding != null)
      throw invalidDocument(null);
    try (InputStream content = body) {
      byte[] bytes = content.readNBytes(MAX_DOCUMENT_BYTES + 1);
      if (bytes.length > MAX_DOCUMENT_BYTES) throw invalidDocument(null);
      List<String> values = json.readValue(bytes, URI_LIST);
      if (values == null
          || values.isEmpty()
          || values.size() > 128
          || values.stream().anyMatch(value -> value == null || value.length() > 512))
        throw invalidDocument(null);
      return List.copyOf(values);
    }
  }

  private static IllegalArgumentException invalidDocument(Throwable cause) {
    return cause == null
        ? new IllegalArgumentException("Invalid sector_identifier_uri document")
        : new IllegalArgumentException("Invalid sector_identifier_uri document", cause);
  }

  static IllegalArgumentException translateFetchFailure(Exception exception) {
    return exception instanceof IllegalArgumentException argument
        ? argument
        : invalidDocument(exception);
  }
}
