package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Step-up for privileged administration (MFA-03, ADR 0017).
 *
 * <p>The evidence is the persisted grant behind the presented access token, checked by {@link
 * RecentIdentityAuthentication}: a password login in the last five minutes on a live OP session of
 * the current security epoch and, when the actor has a second factor, a fresh MFA proof. A token
 * claim or a browser-supplied amr never satisfies it. Each satisfied step-up is audited with the
 * action, the assurance level and the policy version.
 */
@Service
@RequiredArgsConstructor
public class PrivilegedStepUp {
  public static final String POLICY_VERSION = "step-up-v1";

  private final RecentIdentityAuthentication recent;
  private final UserRepository users;
  private final AuditLogService audit;
  private final PairwiseSubjectService pairwiseSubjects;

  /**
   * Validates the presented grant and runs the protected database operation in the same
   * transaction. Revocation takes the same user lock, so it is ordered before or after the action.
   */
  @Transactional
  public <T> T execute(String action, Supplier<T> operation) {
    Objects.requireNonNull(operation, "Privileged operation is required");
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (!(authentication instanceof BearerTokenAuthentication bearer)
        || !(bearer.getTokenAttributes().get("sub") instanceof String subject)
        || !(bearer.getTokenAttributes().get("client_id") instanceof String clientId))
      throw new es.construk.authserver.exception.IdentityReauthenticationRequiredException();
    String actor = pairwiseSubjects.internalUserId(clientId, subject);
    if (actor == null)
      throw new es.construk.authserver.exception.IdentityReauthenticationRequiredException();
    var user =
        users
            .findByUserIdForUpdate(actor)
            .orElseThrow(es.construk.authserver.exception.IdentityReauthenticationRequiredException::new);
    String level;
    if (user.isRequireMfa() || user.getMfaMethod() != null) {
      recent.requireMfa(actor, false);
      level = "mfa";
    } else {
      recent.require(actor, false);
      level = "pwd";
    }
    T result = operation.get();
    audit.record(
        "STEP_UP", "ACTION", action, null, "level=" + level + ";policy=" + POLICY_VERSION);
    return result;
  }
}
