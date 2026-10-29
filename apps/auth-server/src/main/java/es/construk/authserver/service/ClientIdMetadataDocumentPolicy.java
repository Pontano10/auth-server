package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.util.OAuthClientIdMetadataUrls;
import java.net.URI;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Allows only explicitly allowlisted, pre-registered public PKCE clients to use URL client IDs.
 * Metadata documents are not fetched: the database registration remains the source of client
 * policy, as permitted by the pre-registration option in the OAuth Client ID Metadata Document
 * specification.
 */
@Service
@RequiredArgsConstructor
public class ClientIdMetadataDocumentPolicy {
  private final OidcProperties properties;

  public boolean isSupported() {
    return !properties.clientIdMetadataDocumentUrlSet().isEmpty();
  }

  public boolean accepts(Client client) {
    String clientId = client == null ? null : client.getClientId();
    if (!looksLikeHttpsUrl(clientId)) return true;
    if (!OAuthClientIdMetadataUrls.isValid(clientId)
        || !properties.clientIdMetadataDocumentUrlSet().contains(clientId)) return false;
    String authMethod = client.getTokenEndpointAuthMethod();
    return !client.isConfidential()
        && client.isRequirePkce()
        && client.getClientSecretHash() == null
        && client.getClientJwks() == null
        && (authMethod == null || "none".equals(authMethod));
  }

  private static boolean looksLikeHttpsUrl(String clientId) {
    if (clientId == null
        || !(clientId.regionMatches(true, 0, "https:", 0, 6)
            || clientId.regionMatches(true, 0, "http:", 0, 5))) return false;
    try {
      return URI.create(clientId).isAbsolute();
    } catch (IllegalArgumentException ex) {
      return true;
    }
  }
}
