package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ConsentRepository;
import es.construk.authserver.util.OidcClaimsRequest;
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
    return isConsentSatisfied(userId, clientId, requestedScopes, null);
  }

  public boolean isConsentSatisfied(
      String userId, String clientId, String requestedScopes, String requestedClaims) {
    return currentReceipt(userId, clientId, requestedScopes, requestedClaims) != null;
  }

  public String currentReceipt(String userId, String clientId, String requestedScopes) {
    return currentReceipt(userId, clientId, requestedScopes, null);
  }

  public String currentReceipt(
      String userId, String clientId, String requestedScopes, String requestedClaims) {
    return receipt(
        repo.findByUserUserIdAndClientClientId(userId, clientId),
        consentScope(clientId, requestedScopes),
        requestedClaims);
  }

  /**
   * Multigrupo (P2.22): for a client that lets the person pick the active group, consent covers
   * the app, not the group, so {@code group:} selectors are left out of the consent decision.
   */
  private String consentScope(String clientId, String requestedScopes) {
    if (requestedScopes == null || clientId == null) return requestedScopes;
    var client = clients.findById(clientId).orElse(null);
    return consentScope(client, requestedScopes);
  }

  private static String consentScope(Client client, String requestedScopes) {
    if (requestedScopes == null
        || !GroupSelection.selectable(client)
        || !es.construk.authserver.util.OAuthScopes.isValid(requestedScopes)) return requestedScopes;
    return GroupSelection.withoutSelectors(requestedScopes);
  }

  public String currentReceiptForUpdate(String userId, String clientId, String scopes) {
    return currentReceiptForUpdate(userId, clientId, scopes, null);
  }

  public String currentReceiptForUpdate(
      String userId, String clientId, String scopes, String requestedClaims) {
    return receipt(
        repo.findForUpdate(userId, clientId), consentScope(clientId, scopes), requestedClaims);
  }

  private String receipt(Optional<Consent> opt, String requestedScopes, String requestedClaims) {
    if (opt.isEmpty()) return null;
    try {
      var granted = es.construk.authserver.util.OAuthScopes.parse(opt.get().getScopes());
      if (!GroupClaims.groupSelectorsAreSubset(opt.get().getScopes(), requestedScopes)) return null;
      var requested =
          es.construk.authserver.util.OAuthScopes.parse(requestedScopes).stream()
              .filter(s -> !s.equals("openid")) // openid no se pide consentimiento
              .collect(Collectors.toSet());
      if (!granted.containsAll(requested)) return null;
      var grantedClaims = OidcClaimsRequest.parse(opt.get().getClaims());
      var requiredClaims = OidcClaimsRequest.parse(requestedClaims);
      return grantedClaims.contains(requiredClaims) ? opt.get().getId() : null;
    } catch (OidcClaimsRequest.RequestException | es.construk.authserver.exception.OAuthJsonException ex) {
      // An invalid stored consent cannot grant optional identity claims.
      return null;
    }
  }

  public boolean isCurrentReceipt(String userId, String clientId, String scopes, String receipt) {
    return isCurrentReceipt(userId, clientId, scopes, null, receipt);
  }

  public boolean isCurrentReceipt(
      String userId, String clientId, String scopes, String claims, String receipt) {
    return receipt != null && receipt.equals(currentReceipt(userId, clientId, scopes, claims));
  }

  public boolean isCurrentReceiptForUpdate(
      String userId, String clientId, String scopes, String receipt) {
    return isCurrentReceiptForUpdate(userId, clientId, scopes, null, receipt);
  }

  public boolean isCurrentReceiptForUpdate(
      String userId, String clientId, String scopes, String claims, String receipt) {
    return receipt != null
        && receipt.equals(currentReceiptForUpdate(userId, clientId, scopes, claims));
  }

  @Transactional
  public String accept(
      String userId, String clientId, String scopes, jakarta.servlet.http.HttpSession browser) {
    return accept(userId, clientId, scopes, null, browser);
  }

  @Transactional
  public String accept(
      String userId,
      String clientId,
      String scopes,
      String claims,
      jakarta.servlet.http.HttpSession browser) {
    var user =
        users
            .findByUserIdForUpdate(userId)
            .filter(User::isEnabled)
            .orElseThrow(
                () -> new es.construk.authserver.exception.OAuthJsonException("login_required"));
    if (opSessions.current(
            browser, userId, es.construk.authserver.web.AuthenticationEvidence.get(browser))
        == null) throw new es.construk.authserver.exception.OAuthJsonException("login_required");
    return saveOrMerge(user, clients.getReferenceById(clientId), scopes, claims);
  }

  /**
   * Records consent without the screen for a client the global superadministrator marked as the
   * installation's own. Returns null for any other client, so the caller shows the screen. Only
   * confidential clients qualify: a public client cannot prove it is the application it names.
   */
  @Transactional
  public String acceptFirstParty(
      String userId,
      String clientId,
      String scopes,
      String claims,
      jakarta.servlet.http.HttpSession browser) {
    var client = clients.findById(clientId).orElse(null);
    if (client == null || !client.isFirstParty() || !client.isConfidential()) return null;
    return accept(userId, clientId, scopes, claims, browser);
  }

  @Transactional
  public String saveOrMerge(User user, Client client, String requestedScopes) {
    return saveOrMerge(user, client, requestedScopes, null);
  }

  @Transactional
  public String saveOrMerge(User user, Client client, String requestedScopes, String requestedClaims) {
    users
        .findByUserIdForUpdate(user.getUserId())
        .filter(User::isEnabled)
        .orElseThrow(
            () -> new es.construk.authserver.exception.OAuthJsonException("login_required"));
    requestedScopes = consentScope(client, requestedScopes);
    var requested = es.construk.authserver.util.OAuthScopes.parse(requestedScopes);
    OidcClaimsRequest.Request requestedClaimSet;
    try {
      requestedClaimSet =
          OidcClaimsRequest.validate(requestedClaims, client.getAllowedClaims(), requestedScopes);
    } catch (OidcClaimsRequest.RequestException ex) {
      throw new es.construk.authserver.exception.OAuthJsonException(ex.oauthError());
    }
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

    var existingGroupSelectors = GroupClaims.activeGroups(consent.getScopes());
    var requestedGroupSelectors = GroupClaims.activeGroups(requestedScopes);
    var current =
        new LinkedHashSet<>(es.construk.authserver.util.OAuthScopes.parse(consent.getScopes()));
    current.addAll(requested);
    current.removeIf(scope -> scope.startsWith(GroupClaims.GROUP_SCOPE_PREFIX));
    // A newly accepted all-groups request clears old restrictions. A restricted request is stored
    // as restricted even when older consent had no selector; no selector means all groups.
    if (!requestedGroupSelectors.isEmpty()) {
      existingGroupSelectors.forEach(
          slug -> current.add(GroupClaims.GROUP_SCOPE_PREFIX + slug));
      requestedGroupSelectors.forEach(
          slug -> current.add(GroupClaims.GROUP_SCOPE_PREFIX + slug));
    }
    consent.setScopes(String.join(" ", current));
    OidcClaimsRequest.Request previousClaims;
    try {
      previousClaims = OidcClaimsRequest.parse(consent.getClaims());
    } catch (OidcClaimsRequest.RequestException ex) {
      previousClaims = OidcClaimsRequest.Request.none();
    }
    consent.setClaims(previousClaims.union(requestedClaimSet).canonicalJson());
    return repo.save(consent).getId();
  }
}
