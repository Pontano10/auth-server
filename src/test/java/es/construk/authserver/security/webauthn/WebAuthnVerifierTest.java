package es.construk.authserver.security.webauthn;

import static es.construk.authserver.security.webauthn.WebAuthnPolicy.Purpose.*;
import static org.junit.jupiter.api.Assertions.*;

import com.webauthn4j.converter.AuthenticatorDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.*;
import com.webauthn4j.data.attestation.statement.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An independent test authenticator signs bytes with its own EC key; no validator is mocked. */
class WebAuthnVerifierTest {
  final ObjectConverter converter = new ObjectConverter();
  final String rp = "identity.example.test";
  final String origin = "https://" + rp + ":8443";
  final WebAuthnVerifier verifier =
      new WebAuthnVerifier(new WebAuthnPolicy(rp, Set.of(origin), true));
  final byte[] challenge = random(), credentialId = random(), handle = random();
  final WebAuthnVerifier.CredentialBinding binding =
      new WebAuthnVerifier.CredentialBinding("owner", "owner", b64(handle));
  KeyPair key;

  @BeforeEach
  void keys() throws Exception {
    var generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    key = generator.generateKeyPair();
  }

  static byte[] random() {
    byte[] b = new byte[32];
    new SecureRandom().nextBytes(b);
    return b;
  }

  static String b64(byte[] value) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
  }

  static byte[] hash(byte[] value) throws Exception {
    return MessageDigest.getInstance("SHA-256").digest(value);
  }

  byte[] client(String type, String actualOrigin, byte[] actualChallenge, boolean cross) {
    return converter
        .getJsonConverter()
        .writeValueAsBytes(
            Map.of(
                "type",
                type,
                "challenge",
                b64(actualChallenge),
                "origin",
                actualOrigin,
                "crossOrigin",
                cross));
  }

  String registration(String variant) throws Exception {
    byte flags = (byte) 0x45; // UP, UV and attested credential data
    if (variant.equals("up")) flags = (byte) 0x44;
    if (variant.equals("uv")) flags = (byte) 0x41;
    if (variant.equals("backup")) flags = (byte) 0x5d;
    COSEKey cose =
        key.getPublic() instanceof ECPublicKey ec
            ? EC2COSEKey.create(ec, COSEAlgorithmIdentifier.ES256)
            : RSACOSEKey.create((RSAPublicKey) key.getPublic(), COSEAlgorithmIdentifier.RS256);
    var attested = new AttestedCredentialData(AAGUID.ZERO, credentialId, cose);
    var auth =
        new AuthenticatorData<
            com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput>(
            hash((variant.equals("rp") ? "other.test" : rp).getBytes(StandardCharsets.UTF_8)),
            flags,
            0,
            attested);
    var obj = new AttestationObject(auth, new NoneAttestationStatement());
    byte[] c =
        client(
            variant.equals("type") ? "webauthn.get" : "webauthn.create",
            variant.equals("origin") ? "https://evil.example.test" : origin,
            variant.equals("challenge") ? random() : challenge,
            variant.equals("cross"));
    return converter
        .getJsonConverter()
        .writeValueAsString(
            Map.of(
                "id",
                b64(credentialId),
                "rawId",
                b64(credentialId),
                "type",
                "public-key",
                "response",
                Map.of(
                    "attestationObject",
                    b64(converter.getCborConverter().writeValueAsBytes(obj)),
                    "clientDataJSON",
                    b64(c)),
                "clientExtensionResults",
                Map.of()));
  }

  CredentialRecordImpl record(String variant) throws Exception {
    var data = verifier.verifyRegistration(registration(variant), challenge, REGISTRATION);
    return new CredentialRecordImpl(
        data.getAttestationObject(),
        data.getCollectedClientData(),
        data.getClientExtensions(),
        data.getTransports());
  }

  String assertion(String variant, long count) throws Exception {
    byte flags = (byte) (variant.equals("up") ? 4 : variant.equals("uv") ? 1 : 5);
    if (variant.equals("backup")) flags = 0x1d;
    if (variant.equals("backup-invalid")) flags = 0x15;
    byte[] a =
        new AuthenticatorDataConverter(converter)
            .convert(
                new AuthenticatorData<>(
                    hash(
                        (variant.equals("rp") ? "other.test" : rp)
                            .getBytes(StandardCharsets.UTF_8)),
                    flags,
                    count));
    byte[] c =
        client(
            variant.equals("type") ? "webauthn.create" : "webauthn.get",
            variant.equals("origin") ? "https://" + rp + ":9443" : origin,
            variant.equals("challenge") ? random() : challenge,
            variant.equals("cross"));
    var signer =
        Signature.getInstance(
            key.getPublic() instanceof ECPublicKey ? "SHA256withECDSA" : "SHA256withRSA");
    signer.initSign(key.getPrivate());
    signer.update(a);
    signer.update(hash(c));
    byte[] signature = signer.sign();
    if (variant.equals("signature")) signature[signature.length - 1] ^= 1;
    Map<String, Object> response = new LinkedHashMap<>();
    response.put("authenticatorData", b64(a));
    response.put("clientDataJSON", b64(c));
    response.put("signature", b64(signature));
    if (!variant.equals("no-handle"))
      response.put("userHandle", b64(variant.equals("handle") ? random() : handle));
    String id = b64(variant.equals("id") ? random() : credentialId);
    return converter
        .getJsonConverter()
        .writeValueAsString(
            Map.of(
                "id",
                id,
                "rawId",
                id,
                "type",
                "public-key",
                "response",
                response,
                "clientExtensionResults",
                Map.of()));
  }

  @Test
  void aGenuineSignedAssertionAndRegistrationValidateWithoutInventingHardwareTrust()
      throws Exception {
    var r = record("");
    var verified =
        verifier.verifyAuthentication(assertion("", 1), challenge, r, binding, AUTHENTICATION);
    assertTrue(verified.getAuthenticatorData().isFlagUP());
    assertTrue(verified.getAuthenticatorData().isFlagUV());
    assertEquals(1, verified.getAuthenticatorData().getSignCount());
    assertEquals("none", r.getAttestationStatement().getFormat());
  }

  @Test
  void rsaRegistrationAndAssertionsUseTheNegotiatedAlgorithmAndRejectAnotherPrivateKey()
      throws Exception {
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    key = generator.generateKeyPair();
    var r = record("");
    assertNotNull(
        verifier.verifyAuthentication(assertion("", 1), challenge, r, binding, AUTHENTICATION));
    key = generator.generateKeyPair();
    assertThrows(
        IllegalArgumentException.class,
        () ->
            verifier.verifyAuthentication(assertion("", 2), challenge, r, binding, AUTHENTICATION));
  }

  @ParameterizedTest
  @ValueSource(strings = {"origin", "challenge", "type", "rp", "up", "uv", "cross"})
  void registrationRejectsWrongSignedContextOrMissingPresenceAndVerification(String variant)
      throws Exception {
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyRegistration(registration(variant), challenge, REGISTRATION));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "origin",
        "challenge",
        "type",
        "rp",
        "up",
        "uv",
        "cross",
        "signature",
        "handle",
        "id",
        "backup-invalid",
        "backup"
      })
  void assertionsRejectUntrustedContextFlagsAndWrongKeyOwnership(String variant) throws Exception {
    var r = record("");
    var error =
        assertThrows(
            IllegalArgumentException.class,
            () ->
                verifier.verifyAuthentication(
                    assertion(variant, 1), challenge, r, binding, AUTHENTICATION));
    assertEquals("WebAuthn response rejected", error.getMessage());
    assertNull(error.getCause());
  }

  @Test
  void zeroCountersAndSyncedCredentialsAreSupportedButCounterRegressionIsRejected()
      throws Exception {
    var r = record("backup");
    var verified =
        verifier.verifyAuthentication(
            assertion("backup", 0), challenge, r, binding, AUTHENTICATION);
    assertTrue(verified.getAuthenticatorData().isFlagBE());
    assertTrue(verified.getAuthenticatorData().isFlagBS());
    r.setCounter(5);
    assertThrows(
        IllegalArgumentException.class,
        () ->
            verifier.verifyAuthentication(
                assertion("backup", 4), challenge, r, binding, AUTHENTICATION));
  }

  @Test
  void optionalUserHandleNeverRemovesTheBackendOwnerCheck() throws Exception {
    var r = record("");
    String json = assertion("no-handle", 1);
    assertNotNull(verifier.verifyAuthentication(json, challenge, r, binding, AUTHENTICATION));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            verifier.verifyAuthentication(
                json,
                challenge,
                r,
                new WebAuthnVerifier.CredentialBinding("other", "owner", b64(handle)),
                AUTHENTICATION));
  }

  @Test
  void policyMayRelaxUvForOrdinaryAuthenticationButNeverForPrivilegedActions() throws Exception {
    var r = record("");
    var relaxed = new WebAuthnVerifier(new WebAuthnPolicy(rp, Set.of(origin), false));
    String json = assertion("uv", 1);
    assertNotNull(relaxed.verifyAuthentication(json, challenge, r, binding, AUTHENTICATION));
    assertThrows(
        IllegalArgumentException.class,
        () -> relaxed.verifyAuthentication(json, challenge, r, binding, PRIVILEGED_ACTION));
    assertNotNull(
        verifier.verifyAuthentication(assertion("", 2), challenge, r, binding, PRIVILEGED_ACTION));
    assertNotNull(relaxed.verifyRegistration(registration(""), challenge, RECOVERY_ENROLLMENT));
    assertThrows(
        IllegalArgumentException.class,
        () -> relaxed.verifyRegistration(registration("uv"), challenge, RECOVERY_ENROLLMENT));
  }

  @ParameterizedTest
  @ValueSource(strings = {"type", "id", "rawId", "response", "duplicate"})
  void malformedEnvelopesAreRejectedBeforeTheNativeParser(String variant) throws Exception {
    for (boolean register : List.of(true, false)) {
      String json = register ? registration("") : assertion("", 1);
      var tree = (tools.jackson.databind.node.ObjectNode) converter.getJsonMapper().readTree(json);
      if (variant.equals("duplicate")) json = "{\"id\":\"duplicate\"," + json.substring(1);
      else {
        tree.put(variant, variant.equals("id") ? b64(random()) : "invalid");
        json = converter.getJsonMapper().writeValueAsString(tree);
      }
      String body = json;
      var r = record("");
      assertThrows(
          IllegalArgumentException.class,
          () -> {
            if (register) verifier.verifyRegistration(body, challenge, REGISTRATION);
            else verifier.verifyAuthentication(body, challenge, r, binding, AUTHENTICATION);
          });
    }
    var tree =
        (tools.jackson.databind.node.ObjectNode)
            converter.getJsonMapper().readTree(registration(""));
    tree.put("id", b64(random()));
    tree.put("rawId", tree.path("id").asString());
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyRegistration(tree.toString(), challenge, REGISTRATION));
  }

  @Test
  void optionalCrossOriginDefaultsToFalseAndMissingClientDataIsRejected() throws Exception {
    for (boolean register : List.of(true, false)) {
      var r = record("");
      var tree =
          (tools.jackson.databind.node.ObjectNode)
              converter.getJsonMapper().readTree(register ? registration("") : assertion("", 1));
      var response = (tools.jackson.databind.node.ObjectNode) tree.path("response");
      var client =
          (tools.jackson.databind.node.ObjectNode)
              converter
                  .getJsonMapper()
                  .readTree(
                      Base64.getUrlDecoder().decode(response.path("clientDataJSON").asString()));
      client.remove("crossOrigin");
      response.put("clientDataJSON", b64(converter.getJsonMapper().writeValueAsBytes(client)));
      if (register)
        assertNotNull(verifier.verifyRegistration(tree.toString(), challenge, REGISTRATION));
      // Changing clientData invalidates an authentication signature; re-sign its exact bytes.
      else {
        var signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key.getPrivate());
        signer.update(Base64.getUrlDecoder().decode(response.path("authenticatorData").asString()));
        signer.update(hash(converter.getJsonMapper().writeValueAsBytes(client)));
        response.put("signature", b64(signer.sign()));
        assertNotNull(
            verifier.verifyAuthentication(tree.toString(), challenge, r, binding, AUTHENTICATION));
      }
      response.remove("clientDataJSON");
      assertThrows(
          IllegalArgumentException.class,
          () -> {
            if (register) verifier.verifyRegistration(tree.toString(), challenge, REGISTRATION);
            else
              verifier.verifyAuthentication(tree.toString(), challenge, r, binding, AUTHENTICATION);
          });
    }
  }

  @Test
  void malformedInputsAndWrongOperationsFailBeforeAnyAcceptance() throws Exception {
    var r = record("");
    String json = assertion("", 1);
    for (String body :
        Arrays.asList(
            null, " ", "{}", "null", "[]", "{\"response\":null}", "malformed", "x".repeat(65537))) {
      assertThrows(
          IllegalArgumentException.class,
          () -> verifier.verifyRegistration(body, challenge, REGISTRATION));
      assertThrows(
          IllegalArgumentException.class,
          () -> verifier.verifyAuthentication(body, challenge, r, binding, AUTHENTICATION));
    }
    for (byte[] c : Arrays.asList(null, new byte[0], new byte[31])) {
      assertThrows(
          IllegalArgumentException.class,
          () -> verifier.verifyRegistration(registration(""), c, REGISTRATION));
      assertThrows(
          IllegalArgumentException.class,
          () -> verifier.verifyAuthentication(json, c, r, binding, AUTHENTICATION));
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyRegistration(registration(""), challenge, AUTHENTICATION));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyAuthentication(json, challenge, r, binding, REGISTRATION));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyRegistration(registration(""), challenge, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyAuthentication(json, challenge, r, binding, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyAuthentication(json, challenge, null, binding, AUTHENTICATION));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyAuthentication(json, challenge, r, null, AUTHENTICATION));
    for (var b :
        List.of(
            new WebAuthnVerifier.CredentialBinding(null, "owner", b64(handle)),
            new WebAuthnVerifier.CredentialBinding(" ", "owner", b64(handle)),
            new WebAuthnVerifier.CredentialBinding("owner", null, b64(handle)),
            new WebAuthnVerifier.CredentialBinding("owner", "owner", null),
            new WebAuthnVerifier.CredentialBinding("owner", "owner", "!"),
            new WebAuthnVerifier.CredentialBinding("owner", "owner", "a".repeat(25))))
      assertThrows(
          IllegalArgumentException.class,
          () -> verifier.verifyAuthentication(json, challenge, r, b, AUTHENTICATION));
  }
}
