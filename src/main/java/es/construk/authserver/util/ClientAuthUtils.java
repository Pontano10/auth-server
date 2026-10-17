package es.construk.authserver.util;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.springframework.security.crypto.password.PasswordEncoder;

public final class ClientAuthUtils {

  private ClientAuthUtils() {}

  public static Client authenticateClient(
      String authorization,
      String formClientId,
      String formClientSecret,
      ClientRepository clientRepo,
      PasswordEncoder enc) {
    formClientId = OAuthParameters.optional(formClientId);
    formClientSecret = OAuthParameters.optional(formClientSecret);
    String cid = formClientId;
    String csec = formClientSecret;

    if (authorization != null) {
      if (!authorization.regionMatches(true, 0, "Basic ", 0, 6) || formClientSecret != null) {
        throw new OAuthClientAuthException();
      }
      try {
        String decoded =
            new String(
                Base64.getDecoder().decode(authorization.substring(6).trim()),
                StandardCharsets.UTF_8);
        int idx = decoded.indexOf(':');
        if (idx <= 0) throw new OAuthClientAuthException();
        cid = URLDecoder.decode(decoded.substring(0, idx), StandardCharsets.UTF_8);
        csec = URLDecoder.decode(decoded.substring(idx + 1), StandardCharsets.UTF_8);
        if (formClientId != null && !formClientId.equals(cid)) throw new OAuthClientAuthException();
      } catch (IllegalArgumentException ex) {
        throw new OAuthClientAuthException();
      }
    }

    if (cid == null || cid.isBlank() || cid.length() > 100) throw new OAuthClientAuthException();

    Client c = clientRepo.findById(cid).orElseThrow(OAuthClientAuthException::new);

    // confidential → requiere secreto correcto
    if (c.isConfidential()
        && (csec == null
            || csec.isBlank()
            || csec.length() > 256
            || c.getClientSecretHash() == null
            || !enc.matches(csec, c.getClientSecretHash()))) {
      throw new OAuthClientAuthException();
    }
    if (!c.isConfidential() && (authorization != null || formClientSecret != null))
      throw new OAuthClientAuthException();
    return c;
  }
}
