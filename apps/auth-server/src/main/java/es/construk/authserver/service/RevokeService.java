package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.ServiceAccessToken;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.jpa.repository.ServiceAccessTokenRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.TokenDigests;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class RevokeService {
  @jakarta.persistence.PersistenceContext private jakarta.persistence.EntityManager entityManager;

  private final ClientAuthenticationService clientAuthenticationService;
  private final TokenRepository tokenRepo;
  private final ServiceAccessTokenRepository serviceTokenRepo;
  private final GrantLifecycleService grants;

  @Transactional
  public void revoke(
      String authorization, String tokenValue, String hint, String clientId, String clientSecret) {
    revoke(authorization, tokenValue, hint, clientId, clientSecret, null, null);
  }

  @Transactional
  public void revoke(
      String authorization,
      String tokenValue,
      String hint,
      String clientId,
      String clientSecret,
      String clientAssertionType,
      String clientAssertion) {
    Client authenticated =
        clientAuthenticationService.authenticate(
            authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
    if (!TokenDigests.isToken(tokenValue)) return;
    Optional<ServiceAccessToken> serviceToken = findServiceAccessForUpdate(tokenValue);
    if (serviceToken.isPresent()) {
      ServiceAccessToken token = serviceToken.get();
      if (!token.getClient().getClientId().equals(authenticated.getClientId())) return;
      if (token.getRevokedAt() == null) {
        token.setRevokedAt(java.time.Instant.now());
        token.setRevocationReason("TOKEN_REVOCATION");
        serviceTokenRepo.save(token);
      }
      return;
    }
    // Authenticate even when the token does not exist (RFC 7009).
    Optional<Token> opt =
        switch (hint == null ? "" : hint) {
          case "access_token" -> findAccess(tokenValue).or(() -> findRefresh(tokenValue));
          case "refresh_token" -> findRefresh(tokenValue).or(() -> findAccess(tokenValue));
          default -> {
            Optional<Token> byAccess = findAccess(tokenValue);
            yield byAccess.isPresent() ? byAccess : findRefresh(tokenValue);
          }
        };
    if (opt.isEmpty()) return; // RFC7009 → 200 OK aunque no exista

    Token tok = opt.get();
    Client owner = tok.getClient();

    // 2) Autentica cliente (confidential requiere secreto; public basta con client_id coincidente)
    if (!owner.getClientId().equals(authenticated.getClientId())) {
      // cliente autenticado no coincide con el dueño del token → ignora (pero no señales si no
      // quieres)
      return; // 200 OK silencioso
    }

    // 3) Revoca token
    if (tok.getFamilyId() == null) return;
    var family = grants.lock(tok.getFamilyId()).orElse(null);
    if (family == null) return;
    if (entityManager != null) entityManager.refresh(tok);
    tok.setRevoked(true);
    tokenRepo.save(tok);

    if (TokenDigests.matches(tokenValue, tok.getRefreshToken())) {
      grants.revokeLocked(family, "TOKEN_REVOCATION");
    }
  }

  private Optional<Token> findAccess(String value) {
    return tokenRepo
        .findByAccessToken(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getAccessToken()));
  }

  private Optional<Token> findRefresh(String value) {
    return tokenRepo
        .findByRefreshToken(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getRefreshToken()));
  }

  private Optional<ServiceAccessToken> findServiceAccessForUpdate(String value) {
    return serviceTokenRepo
        .findByAccessTokenForUpdate(TokenDigests.digest(value))
        .filter(t -> TokenDigests.matches(value, t.getAccessToken()));
  }
}
