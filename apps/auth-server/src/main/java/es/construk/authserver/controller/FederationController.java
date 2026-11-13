package es.construk.authserver.controller;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.repository.ExternalIdentityRepository;
import es.construk.authserver.jpa.repository.IdentityProviderRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.AuditLogService;
import es.construk.authserver.service.FederationService;
import es.construk.authserver.service.MfaPolicyService;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.web.AuthHandlers;
import es.construk.authserver.web.AuthenticationEvidence;
import es.construk.authserver.web.BrowserLabel;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;

/** Sign-in with an external OpenID Connect provider and management of the linked identities. */
@Controller
@RequiredArgsConstructor
public class FederationController {
  /** A link needs a sign-in no older than this, so a borrowed open browser cannot add one. */
  static final Duration LINK_FRESHNESS = Duration.ofMinutes(15);

  private final FederationService federation;
  private final UserDetailsService userDetails;
  private final UserRepository users;
  private final ExternalIdentityRepository identities;
  private final IdentityProviderRepository providers;
  private final AuditLogService audit;
  private final MfaPolicyService mfaPolicy;

  public record LinkedIdentity(String id, String provider, Instant linkedAt) {}

  @GetMapping("/login/federated/providers")
  @ResponseBody
  public List<FederationService.ProviderView> offered(HttpServletRequest req) {
    var flow = req.getSession(false) == null ? null : PreAuthContext.get(req);
    return flow == null ? List.of() : federation.providersFor(flow.getClientId());
  }

  @PostMapping("/login/federated/{slug}/start")
  @ResponseBody
  public ResponseEntity<?> start(@PathVariable String slug, HttpServletRequest req) {
    var session = req.getSession(false);
    var flow = session == null ? null : PreAuthContext.get(req);
    if (flow == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    return redirectTo(
        () ->
            federation.begin(
                session,
                slug,
                FederationService.Mode.LOGIN,
                flow.getTransactionId(),
                flow.getClientId(),
                null));
  }

  /**
   * Back-Channel Logout receiver (OIDC Back-Channel Logout 1.0). Called by the provider, not by a
   * browser: no cookies, no CSRF token; the signed logout token is the credential.
   */
  @PostMapping(
      value = "/login/federated/{slug}/backchannel-logout",
      consumes = "application/x-www-form-urlencoded")
  @ResponseBody
  public ResponseEntity<Void> backchannelLogout(
      @PathVariable String slug, @RequestParam(name = "logout_token", required = false) String token) {
    return (federation.backchannelLogout(slug, token)
            ? ResponseEntity.ok()
            : ResponseEntity.badRequest())
        .header("Cache-Control", "no-store")
        .build();
  }

  @GetMapping("/login/federated/callback")
  public void callback(
      @RequestParam(required = false) String state,
      @RequestParam(required = false) String code,
      @RequestParam(required = false) String error,
      HttpServletRequest req,
      HttpServletResponse res)
      throws IOException {
    String base = req.getContextPath();
    var session = req.getSession(false);
    if (session == null) {
      res.sendRedirect(base + "/login.html?error=session");
      return;
    }
    var outcome = federation.complete(session, state, code, error);
    if (outcome.mode() == FederationService.Mode.LINK) {
      res.sendRedirect(
          base
              + "/linked-accounts.html"
              + (outcome.kind() == FederationService.Kind.LINKED ? "?linked" : "?error"));
      return;
    }
    var flow = PreAuthContext.get(session, outcome.transactionId());
    if (flow == null) {
      res.sendRedirect(base + "/login.html?error=session");
      return;
    }
    if (outcome.kind() != FederationService.Kind.LOGIN) {
      res.sendRedirect(base + flow.page("login.html") + "&error=federated");
      return;
    }
    synchronized (session) {
      var account = users.findById(outcome.userId()).orElseThrow();
      var user = (SecurityUser) userDetails.loadUserByUsername(account.getUsername());
      req.changeSessionId();
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(
          UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
      SecurityContextHolder.setContext(context);
      new HttpSessionSecurityContextRepository().saveContext(context, req, res);
      session.setAttribute(BrowserLabel.ATTRIBUTE, BrowserLabel.of(AuthHandlers.ua(req)));
      flow.authenticatedAs(session, user.getUserId());
      AuthenticationEvidence.federated(
          session, user.getSecurityEpoch(), flow.getClientId(), outcome.providerMfa());
    }
    res.sendRedirect(base + flow.continuation());
  }

  // --- Linked identities of the signed-in person ---

  @GetMapping("/federation/identities")
  @ResponseBody
  @Transactional(readOnly = true)
  public ResponseEntity<?> linked() {
    String userId = currentUser();
    var names = new java.util.HashMap<String, String>();
    providers.findAll().forEach(p -> names.put(p.getSlug(), p.getName()));
    return ResponseEntity.ok(
        Map.of(
            "identities",
            identities.findByUserIdOrderByLinkedAt(userId).stream()
                .map(i -> new LinkedIdentity(i.getId(), names.getOrDefault(i.getIdpSlug(), i.getIdpSlug()), i.getLinkedAt()))
                .toList(),
            "available",
            providers.findByEnabledTrueOrderByName().stream()
                .map(p -> new FederationService.ProviderView(p.getSlug(), p.getName()))
                .toList()));
  }

  @PostMapping("/federation/link/{slug}")
  @ResponseBody
  public ResponseEntity<?> link(@PathVariable String slug, HttpServletRequest req) {
    String userId = currentUser();
    var session = req.getSession(false);
    var evidence = AuthenticationEvidence.get(session);
    Instant now = Instant.now();
    var account = users.findById(userId).orElse(null);
    boolean policyRequiresMfa =
        account != null
            && (account.isRequireMfa()
                || (evidence != null
                    && evidence.primaryClientId() != null
                    && mfaPolicy.isMfaRequired(userId, evidence.primaryClientId())));
    boolean federatedSignInStillPending =
        evidence != null
            && evidence.methods().contains(AuthenticationEvidence.FEDERATED)
            && !hasRecentMfaEvidence(evidence, now)
            && PreAuthContext.hasPendingForUser(session, userId);
    if (account == null
        || evidence == null
        || evidence.authenticatedAt() == null
        || evidence.authenticatedAt().isAfter(now)
        || evidence.authenticatedAt().plus(LINK_FRESHNESS).isBefore(now)
        || federatedSignInStillPending
        || (policyRequiresMfa && !hasRecentMfaEvidence(evidence, now)))
      return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "reauthentication_required"));
    return redirectTo(
        () -> federation.begin(session, slug, FederationService.Mode.LINK, null, null, userId));
  }

  private static boolean hasRecentMfaEvidence(AuthenticationEvidence evidence, Instant now) {
    var proof = evidence.factorProof();
    if (!evidence.methods().contains("mfa")
        || proof == null
        || !FactorProviderRegistry.currentMfaMethod(proof.getMethod())
        || proof.getVerifiedAt() == null
        || proof.getVerifiedAt().isAfter(now)
        || proof.getVerifiedAt().isBefore(now.minus(LINK_FRESHNESS))) return false;
    return !FactorProviderRegistry.WEBAUTHN_AMR.equals(proof.getMethod())
        || Boolean.TRUE.equals(proof.getUv());
  }

  @DeleteMapping("/federation/identities/{id}")
  @ResponseBody
  @Transactional
  public ResponseEntity<?> unlink(@PathVariable String id) {
    String userId = currentUser();
    var link = identities.findByIdAndUserId(id, userId).orElse(null);
    if (link == null) return ResponseEntity.notFound().build();
    identities.delete(link);
    audit.record("IDENTITY_UNLINKED", "USER", userId, null, "idp=" + link.getIdpSlug());
    return ResponseEntity.noContent().build();
  }

  private ResponseEntity<?> redirectTo(java.util.function.Supplier<String> url) {
    try {
      return ResponseEntity.ok(Map.of("redirect", url.get()));
    } catch (IllegalArgumentException | IllegalStateException ex) {
      return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of("error", "provider_unavailable"));
    }
  }

  /** The signed-in account; these paths require a cookie session, so anything else is refused. */
  private static String currentUser() {
    Authentication auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth != null && auth.getPrincipal() instanceof SecurityUser user) return user.getUserId();
    throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
  }
}
