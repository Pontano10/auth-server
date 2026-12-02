package es.construk.authserver.web;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.OAuthJsonException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import lombok.Getter;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

/** A validated authorization transaction; no implicit last-flow or form-client fallback. */
@Getter
public final class PreAuthContext implements java.io.Serializable {
  private static final long serialVersionUID = 1L;
  private static final String TRANSACTIONS = "auth.transactions";
  /** Client of the login transaction, kept in the flow's own session scope for branding mails. */
  public static final String ORIGIN_CLIENT = "origin.client";
  private final AuthorizeRequest req;
  private final String transactionId;
  private final Instant expiresAt;
  private volatile String userId;
  private volatile boolean passwordRequired;
  private volatile boolean reauthenticated;
  /** The person picked a signed-in account on the chooser: answers prompt=select_account. */
  private volatile boolean accountChosen;
  private volatile boolean mfaOk;
  private volatile boolean riskStepUp;
  private volatile Instant passkeyRecoveryAt;
  private volatile long passkeyRecoveryEpoch;
  private volatile boolean consentOk;
  private volatile String consentId;
  /** Multigrupo (P2.22): group the person picked on the chooser for this transaction. */
  private volatile String chosenGroup;
  /** Second-factor method the person picked on the verification page for this transaction. */
  private volatile String mfaChoice;
  private transient HttpSession ownerSession;

  public void approveConsent(String receipt) {
    consentId = Objects.requireNonNull(receipt);
    consentOk = true;
    persist();
  }

  public void clearConsent() {
    consentOk = false;
    consentId = null;
    persist();
  }

  public void chooseGroup(String slug) {
    chosenGroup = Objects.requireNonNull(slug);
    persist();
  }

  public String getMfaChoice() {
    return mfaChoice;
  }

  public void chooseMfa(String method) {
    mfaChoice = method;
    persist();
  }

  public void setMfaOk(boolean value) {
    mfaOk = value;
    persist();
  }

  public boolean isRiskStepUp() {
    return riskStepUp;
  }

  public void setRiskStepUp(boolean value) {
    riskStepUp = value;
    persist();
  }

  public void setPasskeyRecoveryAt(Instant value) {
    passkeyRecoveryAt = value;
    persist();
  }

  public void setPasskeyRecoveryEpoch(long value) {
    passkeyRecoveryEpoch = value;
    persist();
  }

  public void setConsentOk(boolean value) {
    consentOk = value;
    if (!value) consentId = null;
    persist();
  }

  private PreAuthContext(AuthorizeRequest req, String userId) {
    this.req = Objects.requireNonNull(req);
    this.userId = userId;
    this.transactionId = UUID.randomUUID().toString();
    this.expiresAt = Instant.now().plusSeconds(600);
  }

  public String getClientId() {
    return req.getClientId();
  }

  @SuppressWarnings("unchecked")
  private static Map<String, PreAuthContext> transactions(HttpSession session) {
    var flows = (Map<String, PreAuthContext>) session.getAttribute(TRANSACTIONS);
    if (flows == null) {
      flows = new LinkedHashMap<>();
      session.setAttribute(TRANSACTIONS, flows);
    }
    int previousSize = flows.size();
    flows
        .values()
        .removeIf(
            flow -> {
              boolean expired = !flow.expiresAt.isAfter(Instant.now());
              if (expired) clearFactorState(flow.factorSession(session));
              return expired;
            });
    if (flows.size() != previousSize)
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(flows));
    for (var flow : flows.values()) flow.ownerSession = session;
    return flows;
  }

  /** Reassign the aggregate attribute so Spring Session JDBC records nested flow mutations. */
  private void persist() {
    HttpSession session = ownerSession;
    if (session == null) return;
    synchronized (session) {
      try {
        var flows = transactions(session);
        if (flows.get(transactionId) == this)
          session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(flows));
      } catch (IllegalStateException ex) {
        // The session may have been invalidated by logout while this flow was completing.
      }
    }
  }

  public static PreAuthContext start(HttpSession session, AuthorizeRequest request, String userId) {
    synchronized (session) {
      var flows = transactions(session);
      if (flows.size() >= 10) throw new OAuthJsonException("temporarily_unavailable");
      var flow = new PreAuthContext(request, userId);
      flow.ownerSession = session;
      flow.factorSession(session).setAttribute(ORIGIN_CLIENT, flow.getClientId());
      flows.put(flow.transactionId, flow);
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(flows));
      return flow;
    }
  }

  public static PreAuthContext get(HttpServletRequest request) {
    var session = request.getSession(false);
    var values = request.getParameterValues("transaction_id");
    if (session == null || values == null || values.length != 1) return null;
    String id = values[0];
    if (id == null || !id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) return null;
    synchronized (session) {
      try {
        return transactions(session).get(id);
      } catch (IllegalStateException ex) {
        return null; // Logout may have invalidated this request's session while it waited.
      }
    }
  }

  /** Whether this browser still has an unfinished sign-in transaction for the subject. */
  public static boolean hasPendingForUser(HttpSession session, String userId) {
    if (session == null || userId == null) return false;
    synchronized (session) {
      try {
        return transactions(session).values().stream()
            .anyMatch(flow -> Objects.equals(flow.userId, userId));
      } catch (IllegalStateException ex) {
        return false; // Logout may have invalidated the session while this request waited.
      }
    }
  }

  /** The pending login with this id in the session, or null (used by redirects without a parameter). */
  public static PreAuthContext get(HttpSession session, String id) {
    if (session == null || id == null || !id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))
      return null;
    synchronized (session) {
      try {
        return transactions(session).get(id);
      } catch (IllegalStateException ex) {
        return null;
      }
    }
  }

  public static PreAuthContext authenticated(HttpServletRequest request) {
    var flow = get(request);
    var auth = SecurityContextHolder.getContext().getAuthentication();
    if (flow == null
        || flow.passwordRequired
        || flow.userId == null
        || auth == null
        || !auth.isAuthenticated()
        || auth instanceof AnonymousAuthenticationToken) return null;
    String subject =
        auth.getPrincipal() instanceof SecurityUser user ? user.getUserId() : auth.getName();
    return Objects.equals(flow.userId, subject) ? flow : null;
  }

  public void requirePassword() {
    passwordRequired = true;
    reauthenticated = false;
    persist();
  }

  /**
   * Fresh credentials invalidate interactive gate evidence, while preserving other pending logins.
   */
  public void authenticatedAs(HttpSession session, String subject) {
    synchronized (session) {
      resetGates(session);
      userId = Objects.requireNonNull(subject);
      passwordRequired = false;
      reauthenticated = true;
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(transactions(session)));
    }
  }

  /**
   * The account chooser resumed a live OP session: no new credentials, so the session limits of
   * the client are still checked by /authorize (not a re-authentication), but the account choice
   * answers {@code prompt=select_account}.
   */
  public void resumedAs(HttpSession session, String subject) {
    synchronized (session) {
      resetGates(session);
      userId = Objects.requireNonNull(subject);
      passwordRequired = false;
      reauthenticated = false;
      accountChosen = true;
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(transactions(session)));
    }
  }

  /** Whether this transaction can be resumed with a live session (no forced fresh sign-in). */
  public boolean resumable() {
    return !req.hasPrompt("login") && (req.getMaxAge() == null || req.getMaxAge() > 0);
  }

  private static void resetGates(HttpSession session) {
    for (var flow : transactions(session).values()) {
      flow.mfaOk = false;
      flow.riskStepUp = false;
      flow.passkeyRecoveryAt = null;
      flow.chosenGroup = null;
      flow.mfaChoice = null;
      flow.clearConsent();
      clearFactorState(flow.factorSession(session));
    }
  }

  public static void requireFreshAuthentication(HttpSession session) {
    synchronized (session) {
      resetGates(session);
      var flows = transactions(session);
      for (var flow : flows.values()) flow.requirePassword();
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(flows));
    }
  }

  public HttpSession factorSession(HttpSession session) {
    return new FlowSession(session, transactionId);
  }

  public String continuation() {
    return es.construk.authserver.util.AuthorizeRequests.uri(req)
        + "&transaction_id="
        + transactionId;
  }

  public String page(String name) {
    return "/" + name + "?transaction_id=" + transactionId;
  }

  public static void complete(HttpSession session, PreAuthContext flow) {
    synchronized (session) {
      var flows = transactions(session);
      flows.remove(flow.transactionId);
      clearFactorState(flow.factorSession(session));
      session.setAttribute(TRANSACTIONS, new LinkedHashMap<>(flows));
    }
  }

  private static void clearFactorState(HttpSession factor) {
    for (String name : java.util.Collections.list(factor.getAttributeNames())) {
      if (name.startsWith("mfa.")) factor.removeAttribute(name);
    }
  }

  public static void clear(HttpSession session) {
    if (session != null) {
      synchronized (session) {
        for (var flow : transactions(session).values())
          clearFactorState(flow.factorSession(session));
        session.removeAttribute(TRANSACTIONS);
      }
    }
  }
}
