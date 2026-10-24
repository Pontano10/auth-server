package es.construk.authserver;

import com.webauthn4j.converter.*;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.*;
import com.webauthn4j.data.attestation.statement.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

/** Wire-level test authenticator: independent keys and JCA signatures, no verifier mock. */
final class PasskeyTestAuthenticator {
  final ObjectConverter codec = new ObjectConverter();
  final KeyPair key;
  final byte[] id = new byte[32];
  String handle;
  String origin = "https://auth.test";
  int flags = 5;

  PasskeyTestAuthenticator() throws Exception {
    var g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("secp256r1"));
    key = g.generateKeyPair();
    new SecureRandom().nextBytes(id);
  }

  static String b64(byte[] b) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  static byte[] hash(byte[] b) throws Exception {
    return MessageDigest.getInstance("SHA-256").digest(b);
  }

  byte[] client(String type, String challenge) {
    return codec
        .getJsonMapper()
        .writeValueAsBytes(
            Map.of("type", type, "challenge", challenge, "origin", origin, "crossOrigin", false));
  }

  @SuppressWarnings("unchecked")
  String registration(Map<String, Object> options) throws Exception {
    var rp = (Map<String, Object>) options.get("rp");
    handle = (String) ((Map<String, Object>) options.get("user")).get("id");
    var data =
        new AuthenticatorData<
            com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput>(
            hash(((String) rp.get("id")).getBytes(StandardCharsets.UTF_8)),
            (byte) (flags | 64),
            0,
            new AttestedCredentialData(
                AAGUID.ZERO,
                id,
                EC2COSEKey.create((ECPublicKey) key.getPublic(), COSEAlgorithmIdentifier.ES256)));
    return json(
        Map.of(
            "clientDataJSON",
            b64(client("webauthn.create", (String) options.get("challenge"))),
            "attestationObject",
            b64(
                codec
                    .getCborMapper()
                    .writeValueAsBytes(
                        new AttestationObject(data, new NoneAttestationStatement())))));
  }

  String assertion(Map<String, Object> options, long count) throws Exception {
    byte[] data =
        new AuthenticatorDataConverter(codec)
            .convert(
                new AuthenticatorData<>(
                    hash(((String) options.get("rpId")).getBytes(StandardCharsets.UTF_8)),
                    (byte) flags,
                    count));
    byte[] client = client("webauthn.get", (String) options.get("challenge"));
    var signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(key.getPrivate());
    signer.update(data);
    signer.update(hash(client));
    return json(
        Map.of(
            "clientDataJSON",
            b64(client),
            "authenticatorData",
            b64(data),
            "signature",
            b64(signer.sign()),
            "userHandle",
            handle));
  }

  String json(Map<String, Object> response) {
    return codec
        .getJsonMapper()
        .writeValueAsString(
            Map.of(
                "id",
                b64(id),
                "rawId",
                b64(id),
                "type",
                "public-key",
                "response",
                response,
                "clientExtensionResults",
                Map.of()));
  }
}
