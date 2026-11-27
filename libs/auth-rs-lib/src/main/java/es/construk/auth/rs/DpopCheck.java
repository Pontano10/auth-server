package es.construk.auth.rs;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.DPoPProofContext;
import org.springframework.security.oauth2.jwt.DPoPProofJwtDecoderFactory;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * RFC 9449 at the resource server. A token whose claims carry {@code cnf.jkt} must arrive as
 * {@code Authorization: DPoP <token>} with one {@code DPoP} proof signed by that key, for this
 * method and URL, carrying the token hash ({@code ath}), recent and not replayed. An unbound token
 * presented with the DPoP scheme is refused too. The replay cache is per instance (Spring's).
 */
final class DpopCheck {
  private static final DPoPProofJwtDecoderFactory PROOFS = new DPoPProofJwtDecoderFactory();

  private DpopCheck() {}

  static void require(VerifiedBearer bearer, String token) {
    boolean bound = jkt(bearer.claims()) != null;
    HttpServletRequest request = currentRequest();
    boolean dpopScheme = request != null && DpopBearerTokenResolver.isDpopScheme(request);
    if (!bound && !dpopScheme) return;
    if (!bound) throw invalid("invalid_token", "Token is not DPoP-bound");
    if (!dpopScheme) throw invalid("invalid_token", "DPoP-bound token presented as bearer");
    List<String> proofs = Collections.list(request.getHeaders("DPoP"));
    if (proofs.size() != 1) throw invalid("invalid_dpop_proof", "One DPoP proof is required");
    var context =
        DPoPProofContext.withDPoPProof(proofs.get(0))
            .method(request.getMethod())
            .targetUri(request.getRequestURL().toString())
            .accessToken(new BoundToken(token, bearer))
            .build();
    try {
      PROOFS.createDecoder(context).decode(proofs.get(0));
    } catch (RuntimeException ex) {
      throw invalid("invalid_dpop_proof", "Invalid DPoP proof");
    }
  }

  static String jkt(Map<String, Object> claims) {
    return claims.get("cnf") instanceof Map<?, ?> cnf && cnf.get("jkt") instanceof String jkt
        ? jkt
        : null;
  }

  private static HttpServletRequest currentRequest() {
    return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a
        ? a.getRequest()
        : null;
  }

  private static OAuth2AuthenticationException invalid(String code, String description) {
    return new OAuth2AuthenticationException(new OAuth2Error(code, description, null), description);
  }

  /** The presented token with its claims, as Spring's proof checks expect it. */
  private record BoundToken(String value, VerifiedBearer bearer) implements OAuth2Token, ClaimAccessor {
    @Override
    public String getTokenValue() {
      return value;
    }

    @Override
    public Instant getExpiresAt() {
      return bearer.expiresAt();
    }

    @Override
    public Map<String, Object> getClaims() {
      return bearer.claims();
    }
  }
}
