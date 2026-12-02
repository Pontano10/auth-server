package es.construk.authserver.web;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.FactorProof;
import es.construk.authserver.security.FactorProviderRegistry;
import jakarta.servlet.http.HttpSession;
import java.io.Serializable;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.context.SecurityContextHolder;

/** Evidence of actual authentication events; refreshing tokens never changes it. */
public record AuthenticationEvidence(
    Instant authenticatedAt,
    List<String> methods,
    long securityEpoch,
    FactorProof factorProof,
    String primaryClientId,
    Map<String, FactorProof> factorProofs)
    implements Serializable {
  /** Previous session payloads retain only the last proof they actually recorded. */
  public AuthenticationEvidence(
      Instant authenticatedAt, List<String> methods, long securityEpoch, FactorProof proof,
      String primaryClientId) {
    this(authenticatedAt, methods, securityEpoch, proof, primaryClientId, null);
  }
  public AuthenticationEvidence(Instant authenticatedAt, List<String> methods, long securityEpoch) {
    this(authenticatedAt, methods, securityEpoch, null, null);
  }

  public AuthenticationEvidence(
      Instant authenticatedAt, List<String> methods, long securityEpoch, FactorProof proof) {
    this(authenticatedAt, methods, securityEpoch, proof, null);
  }

  public AuthenticationEvidence {
    methods = List.copyOf(methods);
    factorProofs = factorProofs == null
        ? factorProof == null || factorProof.getMethod() == null
            ? Map.of() : Map.of(factorProof.getMethod(), factorProof)
        : Map.copyOf(factorProofs);
  }

  private static final String ATTRIBUTE = AuthenticationEvidence.class.getName();

  public static AuthenticationEvidence get(HttpSession session) {
    return session == null ? null : (AuthenticationEvidence) session.getAttribute(ATTRIBUTE);
  }

  /** Puts back the evidence of an OP session the browser resumes (account chooser). */
  public static void resume(HttpSession session, AuthenticationEvidence evidence) {
    session.setAttribute(ATTRIBUTE, evidence);
  }

  public static void clear(HttpSession session) {
    if (session != null) session.removeAttribute(ATTRIBUTE);
  }

  public static void password(HttpSession session) {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    long epoch =
        auth != null && auth.getPrincipal() instanceof SecurityUser user
            ? user.getSecurityEpoch()
            : 0;
    password(session, epoch);
  }

  public static void password(HttpSession session, long epoch) {
    password(session, epoch, null);
  }

  public static void password(HttpSession session, long epoch, String clientId) {
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(Instant.now(), List.of("pwd"), epoch, null, clientId));
  }

  /** RFC 8176 `hwk`: a user-verified passkey that signed in on its own, without a password. */
  public static final String PASSKEY = "hwk";

  public static void passkey(HttpSession session, long epoch, String clientId, FactorProof proof) {
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(
            proof.getVerifiedAt(),
            List.of(PASSKEY, "mfa", proof.getMethod()),
            epoch,
            proof,
            clientId));
  }

  /** RFC 8176 `otp`: a one-time code mailed to the user; a single weak factor, never `mfa`. */
  public static final String EMAIL_CODE = "otp";

  public static void emailCode(HttpSession session, long epoch, String clientId) {
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(Instant.now(), List.of(EMAIL_CODE), epoch, null, clientId));
  }

  /** Signed in through an external identity provider; its factors never count as ours. */
  public static final String FEDERATED = "fed";

  public static void federated(HttpSession session, long epoch, String clientId) {
    federated(session, epoch, clientId, false);
  }

  /**
   * RFC 8176 values never reach local checks: the provider's second factor is its own marker, not
   * {@code mfa}, so it cannot satisfy anything that asks for a local factor (step-up, passkeys).
   */
  public static final String FEDERATED_MFA = "fedmfa";

  public static void federated(
      HttpSession session, long epoch, String clientId, boolean providerMfa) {
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(
            Instant.now(),
            providerMfa ? List.of(FEDERATED, FEDERATED_MFA) : List.of(FEDERATED),
            epoch,
            null,
            clientId));
  }

  /** The first factor of this sign-in: password, mailed code, passkey or external provider. */
  public boolean hasPrimaryFactor() {
    if (methods.isEmpty()) return false;
    String first = methods.get(0);
    return "pwd".equals(first)
        || EMAIL_CODE.equals(first)
        || PASSKEY.equals(first)
        || FEDERATED.equals(first);
  }

  /**
   * The {@code amr} of every second factor proven in this sign-in, in order: everything recorded
   * after the {@code mfa} marker (a passkey sign-in counts its passkey as the first of them).
   */
  public List<String> secondFactors() {
    int marker = methods.indexOf("mfa");
    return marker < 0 ? List.of() : methods.subList(marker + 1, methods.size()).stream()
        .filter(method -> !emailCodeSignIn() || !EMAIL_CODE.equals(method)).toList();
  }

  public boolean emailCodeSignIn() {
    return !methods.isEmpty() && EMAIL_CODE.equals(methods.get(0));
  }

  /** True when the sign-in itself has a retained user-verified passkey proof. */
  public boolean passkeySignIn() {
    FactorProof proof = factorProofs.get(FactorProviderRegistry.WEBAUTHN_AMR);
    return authenticatedAt != null && methods.contains(PASSKEY)
        && proof != null
        && Boolean.TRUE.equals(proof.getUv())
        && proof.getVerifiedAt() != null
        && !proof.getVerifiedAt().isBefore(authenticatedAt);
  }

  public static void secondFactor(HttpSession session, String method) {
    secondFactor(session, method, new FactorProof(method, Instant.now(), null, false, method));
  }

  public static void secondFactor(HttpSession session, String method, FactorProof proof) {
    var previous = get(session);
    if (previous == null) return;
    var methods = new java.util.LinkedHashSet<>(previous.methods());
    methods.add("mfa");
    methods.add(method);
    var proofs = new java.util.LinkedHashMap<>(previous.factorProofs());
    if (FactorProviderRegistry.currentMfaMethod(method))
      proofs.put(method, proof);
    session.setAttribute(
        ATTRIBUTE,
        new AuthenticationEvidence(
            previous.authenticatedAt(),
            List.copyOf(methods),
            previous.securityEpoch(),
            proof,
            previous.primaryClientId(),
            proofs));
  }
}
