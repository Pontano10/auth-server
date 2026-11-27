package es.construk.authserver.service;

import com.nimbusds.jose.jwk.JWK;
import es.construk.authserver.Constants;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.jpa.entity.Client;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.DPoPProofContext;
import org.springframework.security.oauth2.jwt.DPoPProofJwtDecoderFactory;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

/**
 * DPoP (RFC 9449) at the token endpoint. A client with {@code dpop_bound_access_tokens} must send
 * one valid proof with every token request; the access token (and, for a public client, the
 * refresh token) is then bound to the proof's key through its SHA-256 thumbprint ({@code jkt}).
 * Clients without the setting keep bearer tokens and any DPoP header is ignored, as before.
 *
 * <p>Checks (§4.3): one header, {@code typ=dpop+jwt}, asymmetric RSA/EC algorithm, public
 * {@code jwk} that verifies the signature, {@code htm}, {@code htu} equal to the token endpoint,
 * {@code iat} within 30 s and a {@code jti} used once. The replay record lives in the database, so
 * a proof cannot be reused against another instance.
 */
@Service
@RequiredArgsConstructor
public class DpopProofService {
  public static final String HEADER = "DPoP";
  public static final String TOKEN_TYPE = "DPoP";
  /** Algorithms the proof may use (RSA and EC families, as the verifier accepts). */
  public static final List<String> SIGNING_ALGS =
      List.of("ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512");

  private static final Duration REPLAY_WINDOW = Duration.ofSeconds(60);

  private final JdbcTemplate jdbc;
  private final JwtService jwtService;

  /** The DPoP headers of a token request, read before the client is authenticated. */
  public record Proofs(List<String> values) {
    public Proofs {
      values = values == null ? List.of() : List.copyOf(values);
    }

    public static Proofs of(HttpServletRequest request) {
      return new Proofs(Collections.list(request.getHeaders(HEADER)));
    }

    public static Proofs none() {
      return new Proofs(List.of());
    }
  }

  /**
   * Key thumbprint the new tokens are bound to, or {@code null} for bearer tokens.
   *
   * @param force verify even if the client does not require DPoP (a bound refresh or subject
   *     token must keep its key)
   */
  public String bindTokenRequest(Client client, Proofs proofs, boolean force) {
    if (!client.isDpopBoundAccessTokens() && !force) return null;
    if (proofs == null || proofs.values().size() != 1) throw invalidProof();
    return verify(proofs.values().get(0), "POST", tokenEndpoint());
  }

  public String tokenEndpoint() {
    return jwtService.getIssuer() + Constants.AuthServer.TOKEN;
  }

  /** Verifies one proof for {@code method} and {@code uri}; returns the key thumbprint. */
  String verify(String proof, String method, String uri) {
    if (proof == null || proof.isBlank() || proof.length() > 8192) throw invalidProof();
    var factory = new DPoPProofJwtDecoderFactory();
    factory.setJwtValidatorFactory(
        DPoPProofJwtDecoderFactory.createDefaultJwtValidatorFactory(List.of(sharedReplayCheck())));
    Jwt jwt;
    try {
      jwt =
          factory
              .createDecoder(
                  DPoPProofContext.withDPoPProof(proof).method(method).targetUri(uri).build())
              .decode(proof);
    } catch (RuntimeException ex) {
      throw invalidProof();
    }
    String jkt = thumbprint(jwt);
    if (jkt == null) throw invalidProof();
    return jkt;
  }

  private OAuth2TokenValidator<Jwt> sharedReplayCheck() {
    return jwt -> {
      String jkt = thumbprint(jwt);
      Instant iat = jwt.getIssuedAt();
      if (jkt == null || jwt.getId() == null || jwt.getId().isBlank() || iat == null)
        return failure();
      String id = sha256(jkt.length() + ":" + jkt + jwt.getId());
      int inserted =
          jdbc.update(
              "INSERT INTO oidc_dpop_proof_replay (id, expires_at) VALUES (?, ?)"
                  + " ON CONFLICT DO NOTHING",
              id,
              Timestamp.from(iat.plus(REPLAY_WINDOW)));
      return inserted == 1 ? OAuth2TokenValidatorResult.success() : failure();
    };
  }

  private static OAuth2TokenValidatorResult failure() {
    return OAuth2TokenValidatorResult.failure(
        new OAuth2Error("invalid_dpop_proof", "DPoP proof already used or incomplete", null));
  }

  @SuppressWarnings("unchecked")
  static String thumbprint(Jwt jwt) {
    try {
      Object jwk = jwt.getHeaders().get("jwk");
      if (!(jwk instanceof Map<?, ?> map)) return null;
      return JWK.parse((Map<String, Object>) map).computeThumbprint().toString();
    } catch (Exception ex) {
      return null;
    }
  }

  static String sha256(String value) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 is unavailable", ex);
    }
  }

  public static OAuthJsonException invalidProof() {
    return new OAuthJsonException("invalid_dpop_proof");
  }
}
