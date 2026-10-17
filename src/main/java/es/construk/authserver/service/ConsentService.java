package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ConsentRepository;
import java.util.*;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ConsentService {
  private final ConsentRepository repo;
  private final es.construk.authserver.jpa.repository.UserRepository users;
  private final es.construk.authserver.jpa.repository.ClientRepository clients;
  private final OpSessionManager opSessions;

  public boolean isConsentSatisfied(String userId, String clientId, String requestedScopes) {
    return currentReceipt(userId, clientId, requestedScopes) != null;
  }

  public String currentReceipt(String userId, String clientId, String requestedScopes) {
    return receipt(repo.findByUserUserIdAndClientClientId(userId, clientId), requestedScopes);
  }

  public String currentReceiptForUpdate(String userId, String clientId, String scopes) {
    return receipt(repo.findForUpdate(userId, clientId), scopes);
  }

  private String receipt(Optional<Consent> opt, String requestedScopes) {
    if (opt.isEmpty()) return null;
    var granted = es.construk.authserver.util.OAuthScopes.parse(opt.get().getScopes());
    var requested =
        es.construk.authserver.util.OAuthScopes.parse(requestedScopes).stream()
            .filter(s -> !s.equals("openid")) // openid no se pide consentimiento
            .collect(Collectors.toSet());
    return granted.containsAll(requested) ? opt.get().getId() : null;
  }

  public boolean isCurrentReceipt(String userId, String clientId, String scopes, String receipt) {
    return receipt != null && receipt.equals(currentReceipt(userId, clientId, scopes));
  }

  public boolean isCurrentReceiptForUpdate(
      String userId, String clientId, String scopes, String receipt) {
    return receipt != null && receipt.equals(currentReceiptForUpdate(userId, clientId, scopes));
  }

  @Transactional
  public String accept(
      String userId, String clientId, String scopes, jakarta.servlet.http.HttpSession browser) {
    var user =
        users
            .findByUserIdForUpdate(userId)
            .filter(User::isEnabled)
            .orElseThrow(
                () -> new es.construk.authserver.exception.OAuthJsonException("login_required"));
    if (opSessions.current(
            browser, userId, es.construk.authserver.web.AuthenticationEvidence.get(browser))
        == null) throw new es.construk.authserver.exception.OAuthJsonException("login_required");
    return saveOrMerge(user, clients.getReferenceById(clientId), scopes);
  }

  @Transactional
  public String saveOrMerge(User user, Client client, String requestedScopes) {
    users
        .findByUserIdForUpdate(user.getUserId())
        .filter(User::isEnabled)
        .orElseThrow(
            () -> new es.construk.authserver.exception.OAuthJsonException("login_required"));
    var requested = es.construk.authserver.util.OAuthScopes.parse(requestedScopes);
    var consent =
        repo.findForUpdate(user.getUserId(), client.getClientId())
            .orElseGet(
                () -> {
                  var c = new Consent();
                  c.setUser(user);
                  c.setClient(client);
                  c.setScopes("openid");
                  return c;
                });

    var current =
        new LinkedHashSet<>(es.construk.authserver.util.OAuthScopes.parse(consent.getScopes()));
    current.addAll(requested);
    consent.setScopes(String.join(" ", current));
    return repo.save(consent).getId();
  }
}
