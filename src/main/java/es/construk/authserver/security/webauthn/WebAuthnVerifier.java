package es.construk.authserver.security.webauthn;

import com.webauthn4j.WebAuthnAuthenticationManager;
import com.webauthn4j.WebAuthnRegistrationManager;
import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.credential.CredentialRecord;
import com.webauthn4j.data.*;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.verifier.exception.VerificationException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.json.JsonMapper;

/** Protocol verification without persistence. The caller must atomically consume its ceremony. */
public final class WebAuthnVerifier {
  public record CredentialBinding(
      String subjectUserId, String credentialOwnerId, String userHandle) {}

  private static final JsonMapper ENVELOPE =
      JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
  private final WebAuthnPolicy policy;
  private final WebAuthnRegistrationManager registration =
      WebAuthnRegistrationManager.createNonStrictWebAuthnRegistrationManager();
  private final WebAuthnAuthenticationManager authentication = new WebAuthnAuthenticationManager();
  private static final List<PublicKeyCredentialParameters> ALGORITHMS =
      List.of(
          new PublicKeyCredentialParameters(
              PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
          new PublicKeyCredentialParameters(
              PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256));

  public WebAuthnVerifier(WebAuthnPolicy policy) {
    this.policy = Objects.requireNonNull(policy);
  }

  public RegistrationData verifyRegistration(
      String json, byte[] challenge, WebAuthnPolicy.Purpose purpose) {
    try {
      byte[] credentialId = input(json, purpose, true);
      var data = registration.parse(json);
      var client = data.getCollectedClientData();
      var attestation = data.getAttestationObject();
      if (client == null
          || Boolean.TRUE.equals(client.getCrossOrigin())
          || attestation == null
          || !"none".equals(attestation.getFormat())) throw rejected();
      var verified =
          registration.verify(
              data,
              new RegistrationParameters(
                  server(challenge), ALGORITHMS, policy.requiresUv(purpose), true));
      var authenticatorData = attestation.getAuthenticatorData();
      var attested = authenticatorData.getAttestedCredentialData();
      if (attested == null || !MessageDigest.isEqual(credentialId, attested.getCredentialId()))
        throw rejected();
      return verified;
    } catch (DataConversionException
        | VerificationException
        | IllegalArgumentException
        | JacksonException ex) {
      throw rejected();
    }
  }

  /**
   * Binding and credential come from the owned database row, not response IDs supplied by a client.
   */
  public AuthenticationData verifyAuthentication(
      String json,
      byte[] challenge,
      CredentialRecord credential,
      CredentialBinding binding,
      WebAuthnPolicy.Purpose purpose) {
    try {
      input(json, purpose, false);
      if (credential == null
          || binding == null
          || binding.subjectUserId() == null
          || binding.subjectUserId().isBlank()
          || !binding.subjectUserId().equals(binding.credentialOwnerId())
          || binding.userHandle() == null
          || !binding.userHandle().matches("[A-Za-z0-9_-]{22,86}")) throw rejected();
      byte[] expectedHandle = Base64.getUrlDecoder().decode(binding.userHandle());
      if (expectedHandle.length < 16 || expectedHandle.length > 64) throw rejected();
      var data = authentication.parse(json);
      var client = data.getCollectedClientData();
      byte[] responseHandle = data.getUserHandle();
      if (client == null
          || Boolean.TRUE.equals(client.getCrossOrigin())
          || (responseHandle != null && !MessageDigest.isEqual(responseHandle, expectedHandle)))
        throw rejected();
      return authentication.verify(
          data,
          new AuthenticationParameters(
              server(challenge),
              credential,
              List.of(credential.getAttestedCredentialData().getCredentialId()),
              policy.requiresUv(purpose),
              true));
    } catch (DataConversionException
        | VerificationException
        | IllegalArgumentException
        | JacksonException ex) {
      throw rejected();
    }
  }

  private ServerProperty server(byte[] challenge) {
    if (challenge == null || challenge.length != 32) throw rejected();
    return ServerProperty.builder()
        .origins(policy.trustedOrigins())
        .rpId(policy.rpId())
        .challenge(new DefaultChallenge(challenge))
        .build();
  }

  private static byte[] input(String json, WebAuthnPolicy.Purpose purpose, boolean register) {
    if (json == null
        || json.isBlank()
        || json.length() > 65536
        || purpose == null
        || register
            != (purpose == WebAuthnPolicy.Purpose.REGISTRATION
                || purpose == WebAuthnPolicy.Purpose.RECOVERY_ENROLLMENT)) throw rejected();
    // The library assumes a non-null response envelope. Reject missing fields before its parser.
    var envelope = ENVELOPE.readTree(json);
    if (!envelope.isObject()
        || !envelope.path("response").isObject()
        || !"public-key".equals(envelope.path("type").asString())
        || !envelope.path("rawId").isString()
        || !envelope.path("id").isString()) throw rejected();
    String id = envelope.path("id").asString();
    if (id.isEmpty()
        || !id.equals(envelope.path("rawId").asString())
        || !id.matches("[A-Za-z0-9_-]+")) throw rejected();
    return Base64.getUrlDecoder().decode(id);
  }

  private static IllegalArgumentException rejected() {
    return new IllegalArgumentException("WebAuthn response rejected");
  }
}
