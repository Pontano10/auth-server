package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;

/** Validates CIMD only for operator-allowlisted, pre-registered public clients. */
@Service
public class ClientIdMetadataDocumentService {
  private static final Duration CACHE_TTL = Duration.ofMinutes(5);
  private static final Set<String> ALLOWED_GRANTS = Set.of("authorization_code", "refresh_token");
  private static final Set<String> ALLOWED_RESPONSES = Set.of("code");

  private final Set<String> allowedUrls;
  private final ClientIdMetadataDocumentFetcher fetcher;
  private final Clock clock;
  private final Map<String, CachedDocument> cache = new ConcurrentHashMap<>();

  @Autowired
  public ClientIdMetadataDocumentService(
      OidcProperties properties, ClientIdMetadataDocumentFetcher fetcher) {
    this(properties, fetcher, Clock.systemUTC());
  }

  ClientIdMetadataDocumentService(
      OidcProperties properties, ClientIdMetadataDocumentFetcher fetcher, Clock clock) {
    this.allowedUrls = Set.copyOf(properties.getClientIdMetadataDocumentUrls());
    this.fetcher = fetcher;
    this.clock = clock;
  }

  /** Pre-registered database policy remains authoritative; CIMD may only confirm that policy. */
  public void validate(Client client, String redirectUri) {
    String clientId = client.getClientId();
    if (!allowedUrls.contains(clientId)) return;

    ClientMetadata metadata = document(clientId);
    Set<String> registeredRedirects =
        client.getRedirectUris().stream().map(ClientRedirectUri::getUri).collect(java.util.stream.Collectors.toSet());
    Set<String> registeredGrants =
        client.getAllowedGrantTypes().stream()
            .map(ClientGrantType::getGrantType)
            .collect(java.util.stream.Collectors.toSet());
    if (client.isConfidential()
        || !client.isRequirePkce()
        || !"none".equals(client.getTokenEndpointAuthMethod())
        || !registeredGrants.equals(ALLOWED_GRANTS)
        || !new HashSet<>(metadata.redirectUris()).equals(registeredRedirects)
        || !metadata.redirectUris().contains(redirectUri)) {
      throw invalidClient();
    }
  }

  private ClientMetadata document(String clientId) {
    CachedDocument current = cache.get(clientId);
    Instant now = clock.instant();
    if (current != null && current.expiresAt().isAfter(now)) return current.document();
    synchronized (cache) {
      current = cache.get(clientId);
      now = clock.instant();
      if (current != null && current.expiresAt().isAfter(now)) return current.document();
      try {
        ClientMetadata loaded = parse(fetcher.fetch(URI.create(clientId)), clientId);
        cache.put(clientId, new CachedDocument(loaded, now.plus(CACHE_TTL)));
        return loaded;
      } catch (OAuthJsonException exception) {
        throw exception;
      } catch (RuntimeException exception) {
        cache.remove(clientId);
        throw invalidClient();
      }
    }
  }

  private static ClientMetadata parse(JsonNode json, String clientId) {
    String documentId = text(json, "client_id", 512);
    String name = text(json, "client_name", 128);
    List<String> redirectUris = stringArray(json, "redirect_uris", 1, 16, 512);
    List<String> grants = stringArray(json, "grant_types", 2, 2, 64);
    List<String> responses = stringArray(json, "response_types", 1, 1, 32);
    String authenticationMethod = text(json, "token_endpoint_auth_method", 32);
    if (!clientId.equals(documentId)
        || name.isBlank()
        || new HashSet<>(redirectUris).size() != redirectUris.size()
        || redirectUris.stream().anyMatch(uri -> !es.construk.authserver.util.OAuthUris.isSafeRedirect(uri))
        || !new HashSet<>(grants).equals(ALLOWED_GRANTS)
        || !new HashSet<>(responses).equals(ALLOWED_RESPONSES)
        || !"none".equals(authenticationMethod)) {
      throw invalidClient();
    }
    return new ClientMetadata(documentId, name, redirectUris);
  }

  private static String text(JsonNode parent, String property, int maxLength) {
    JsonNode value = parent.get(property);
    if (value == null || !value.isTextual() || value.stringValue().length() > maxLength) {
      throw invalidClient();
    }
    return value.stringValue();
  }

  private static List<String> stringArray(
      JsonNode parent, String property, int minItems, int maxItems, int maxLength) {
    JsonNode values = parent.get(property);
    if (values == null || !values.isArray() || values.size() < minItems || values.size() > maxItems) {
      throw invalidClient();
    }
    return java.util.stream.StreamSupport.stream(values.spliterator(), false)
        .map(
            value -> {
              if (!value.isTextual() || value.stringValue().isBlank() || value.stringValue().length() > maxLength) {
                throw invalidClient();
              }
              return value.stringValue();
            })
        .toList();
  }

  private static OAuthJsonException invalidClient() {
    return new OAuthJsonException("invalid_request");
  }

  private record ClientMetadata(String clientId, String clientName, List<String> redirectUris) {}

  private record CachedDocument(ClientMetadata document, Instant expiresAt) {}
}
