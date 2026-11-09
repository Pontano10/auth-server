package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.ExternalIdentityRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.mail.IdentityMailService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Administrators cannot sign in through an external identity provider. When a role change makes
 * someone privileged (or stops them being so) and they have linked accounts, they are told by
 * e-mail what changes for them, and the notice is audited.
 *
 * <p>Call {@link #wasPrivileged} before the change and {@link #notifyIfChanged} after it, inside
 * the same transaction.
 */
@Service
@RequiredArgsConstructor
public class PrivilegeChangeNotice {
  private final PrivilegedAccounts privileged;
  private final ExternalIdentityRepository identities;
  private final UserRepository users;
  private final IdentityMailService mail;
  private final AuditLogService audit;

  public boolean wasPrivileged(String userId) {
    return privileged.isPrivileged(userId);
  }

  public void notifyIfChanged(String userId, boolean was) {
    boolean now = privileged.isPrivileged(userId);
    if (now == was || identities.findByUserIdOrderByLinkedAt(userId).isEmpty()) return;
    users
        .findById(userId)
        .ifPresent(
            user -> {
              mail.privilegeChanged(user, now);
              audit.record(
                  "PRIVILEGE_CHANGE_NOTICE", "USER", userId, null, "privileged=" + now);
            });
  }
}
