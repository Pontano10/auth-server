package es.construk.authserver.service;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.jpa.entity.ExternalIdentity;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ExternalIdentityRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.mail.IdentityMailService;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class PrivilegeChangeNoticeTest {
  PrivilegedAccounts privileged = mock(PrivilegedAccounts.class);
  ExternalIdentityRepository identities = mock(ExternalIdentityRepository.class);
  UserRepository users = mock(UserRepository.class);
  IdentityMailService mail = mock(IdentityMailService.class);
  AuditLogService audit = mock(AuditLogService.class);
  PrivilegeChangeNotice notice = new PrivilegeChangeNotice(privileged, identities, users, mail, audit);
  User user = mock(User.class);

  @Test
  void warnsOnlyWhenPrivilegeChangesAndThereAreLinkedAccounts() {
    when(users.findById("u1")).thenReturn(Optional.of(user));
    when(identities.findByUserIdOrderByLinkedAt("u1")).thenReturn(List.of(new ExternalIdentity()));

    // becomes privileged
    when(privileged.isPrivileged("u1")).thenReturn(false, true);
    boolean was = notice.wasPrivileged("u1");
    notice.notifyIfChanged("u1", was);
    verify(mail).privilegeChanged(user, true);
    verify(audit).record(eq("PRIVILEGE_CHANGE_NOTICE"), eq("USER"), eq("u1"), any(), eq("privileged=true"));

    // stops being privileged
    when(privileged.isPrivileged("u1")).thenReturn(true, false);
    notice.notifyIfChanged("u1", notice.wasPrivileged("u1"));
    verify(mail).privilegeChanged(user, false);
  }

  @Test
  void staysSilentWithoutAChangeOrWithoutLinkedAccounts() {
    when(users.findById("u1")).thenReturn(Optional.of(user));
    when(identities.findByUserIdOrderByLinkedAt("u1")).thenReturn(List.of(new ExternalIdentity()));
    when(privileged.isPrivileged("u1")).thenReturn(true);
    notice.notifyIfChanged("u1", true);

    when(identities.findByUserIdOrderByLinkedAt("u1")).thenReturn(List.of());
    when(privileged.isPrivileged("u1")).thenReturn(false);
    notice.notifyIfChanged("u1", true);
    verify(mail, never()).privilegeChanged(any(), org.mockito.ArgumentMatchers.anyBoolean());
  }
}
