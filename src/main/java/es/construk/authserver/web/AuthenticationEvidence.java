package es.construk.authserver.web;

import jakarta.servlet.http.HttpSession;
import java.io.Serializable;
import java.time.Instant;
import java.util.List;

/** Evidence of actual authentication events; refreshing tokens never changes it. */
public record AuthenticationEvidence(
    Instant authenticatedAt, List<String> methods, long securityEpoch) implements Serializable {
  private static final String ATTRIBUTE = AuthenticationEvidence.class.getName();

  public static AuthenticationEvidence get(HttpSession session) {
    return session == null ? null : (AuthenticationEvidence) session.getAttribute(ATTRIBUTE);
  }

  public static void clear(HttpSession session) {
    if (session != null) session.removeAttribute(ATTRIBUTE);
  }

  public static void password(HttpSession session) {
    var auth =
        org.springframework.security.core.context.SecurityContextHolder.getContext()
            .getAuthentication();
    long epoch =
        auth != null
                && auth.getPrincipal() instanceof es.construk.authserver.config.SecurityUser user
            ? user.getSecurityEpoch()
            : 0;
    password(session, epoch);
  }

  public static void password(HttpSession session, long epoch) {
    session.setAttribute(
        ATTRIBUTE, new AuthenticationEvidence(Instant.now(), List.of("pwd"), epoch));
  }

  public static void secondFactor(HttpSession session, String method) {
    var previous = get(session);
    if (previous == null) return;
    var methods = new java.util.LinkedHashSet<>(previous.methods());
    methods.add("mfa");
    methods.add(method);
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(
            previous.authenticatedAt(), List.copyOf(methods), previous.securityEpoch()));
  }
}
