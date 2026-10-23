package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import java.net.IDN;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/** Resolves and validates the OIDC sector identifier for a registered client. */
@Service
public class SectorIdentifierPolicy {
  private final SectorIdentifierDocumentFetcher documents;

  public SectorIdentifierPolicy(SectorIdentifierDocumentFetcher documents) {
    this.documents = documents;
  }

  public String validateAndResolve(Client client) {
    List<String> redirects =
        client.getRedirectUris().stream().map(ClientRedirectUri::getUri).toList();
    if (redirects.isEmpty()) throw invalid("pairwise requiere redirect_uri registrados");
    if (client.getSectorIdentifierUri() != null && !client.getSectorIdentifierUri().isBlank()) {
      URI sectorUri = parseSectorUri(client.getSectorIdentifierUri());
      List<String> registeredValues = documents.fetch(sectorUri);
      if (!registeredValues.containsAll(redirects))
        throw invalid("sector_identifier_uri no contiene todos los redirect_uri registrados");
      return normalizeHost(sectorUri.getHost());
    }
    Set<String> hosts =
        redirects.stream().map(SectorIdentifierPolicy::redirectHost).collect(Collectors.toSet());
    if (hosts.contains(null) || hosts.size() != 1)
      throw invalid("redirect_uri de varios hosts requieren sector_identifier_uri");
    return hosts.iterator().next();
  }

  /** Resolves a previously validated registration without a network request. */
  public String sectorIdentifier(Client client) {
    if (client.getSectorIdentifierUri() != null && !client.getSectorIdentifierUri().isBlank())
      return normalizeHost(parseSectorUri(client.getSectorIdentifierUri()).getHost());
    List<String> redirects =
        client.getRedirectUris().stream().map(ClientRedirectUri::getUri).toList();
    Set<String> hosts = redirects.stream().map(SectorIdentifierPolicy::redirectHost).collect(Collectors.toSet());
    if (hosts.size() != 1 || hosts.contains(null))
      throw invalid("pairwise client has no single validated sector");
    return hosts.iterator().next();
  }

  private static URI parseSectorUri(String value) {
    try {
      if (value == null || value.length() > 512 || value.chars().anyMatch(c -> c <= 32 || c == 127))
        throw new IllegalArgumentException();
      URI uri = URI.create(value);
      if (!"https".equalsIgnoreCase(uri.getScheme())
          || uri.getHost() == null
          || uri.getRawUserInfo() != null
          || uri.getRawFragment() != null
          || uri.getPort() == 0
          || uri.getPort() > 65535)
        throw new IllegalArgumentException();
      return uri;
    } catch (IllegalArgumentException ex) {
      throw invalid("sector_identifier_uri debe ser una URL HTTPS válida");
    }
  }

  private static String redirectHost(String value) {
    try {
      URI uri = URI.create(value);
      return uri.getHost() == null ? null : normalizeHost(uri.getHost());
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  private static String normalizeHost(String value) {
    String host = value;
    if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
    try {
      String normalized =
          host.indexOf(':') >= 0
              ? host.toLowerCase(Locale.ROOT)
              : IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
      return normalized.endsWith(".") ? normalized.substring(0, normalized.length() - 1) : normalized;
    } catch (IllegalArgumentException ex) {
      throw invalid("sector_identifier host inválido");
    }
  }

  private static IllegalArgumentException invalid(String message) {
    return new IllegalArgumentException(message);
  }
}
