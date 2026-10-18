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
import lombok.Setter;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

/** A validated authorization transaction; no implicit last-flow or form-client fallback. */
@Getter
public final class PreAuthContext implements java.io.Serializable {
  private static final long serialVersionUID = 1L;
  private static final String TRANSACTIONS = "auth.transactions";
  private final AuthorizeRequest req;
  private final String transactionId;
  private final Instant expiresAt;
  private volatile String userId;
  private volatile boolean passwordRequired;
  private volatile boolean reauthenticated;
  @Setter private volatile boolean mfaOk;
  @Setter private volatile Instant passkeyRecoveryAt;
  @Setter private volatile long passkeyRecoveryEpoch;
  @Setter private volatile boolean consentOk;
  private volatile String consentId;

  public void approveConsent(String receipt) {
    consentId = Objects.requireNonNull(receipt);
    consentOk = true;
  }

  public void clearConsent() {
    consentOk = false;
    consentId = null;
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
    flows
        .values()
        .removeIf(
            flow -> {
              boolean expired = !flow.expiresAt.isAfter(Instant.now());
              if (expired) clearFactorState(flow.factorSession(session));
              return expired;
            });
    return flows;
  }

  public static PreAuthContext start(HttpSession session, AuthorizeRequest request, String userId) {
    synchronized (session) {
      var flows = transactions(session);
      if (flows.size() >= 10) throw new OAuthJsonException("temporarily_unavailable");
      var flow = new PreAuthContext(request, userId);
      flows.put(flow.transactionId, flow);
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
    }
  }

  private static void resetGates(HttpSession session) {
    for (var flow : transactions(session).values()) {
      flow.mfaOk = false;
      flow.passkeyRecoveryAt = null;
      flow.clearConsent();
      clearFactorState(flow.factorSession(session));
    }
  }

  public static void requireFreshAuthentication(HttpSession session) {
    synchronized (session) {
      resetGates(session);
      for (var flow : transactions(session).values()) flow.requirePassword();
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
      transactions(session).remove(flow.transactionId);
      clearFactorState(flow.factorSession(session));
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
