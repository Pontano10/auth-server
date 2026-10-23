package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import java.util.Map;

/**
 * Add application-specific JWT claims without replacing protocol or authentication claims. Claim
 * names must be nonblank, nonnull and unique across all customizers; values must be nonnull. A
 * collision, including with the built-in authorization namespace, aborts issuance. Register a
 * Spring bean. Opaque access tokens do not execute this JWT-only extension.
 */
@FunctionalInterface
public interface AccessTokenClaimsCustomizer {
  Map<String, Object> claims(Client client, String subject, String scope, String audience);
}
