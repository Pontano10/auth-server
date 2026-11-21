package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.security.TemporaryPasswordSupport;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminUserService {

  private final UserRepository userRepository;
  private final PasswordEncoder passwordEncoder;
  private final AuditLogService auditLogService;
  private final PasswordStrengthService passwordStrengthService;
  private final PasswordHistoryService passwordHistoryService;
  private final AuthorizationRevocationService credentialRevocationService;
  private final UserLifecycleEvents events;

  @Transactional
  public void blockUser(String userId) {
    User user = findUser(userId);
    boolean changed = user.isEnabled();
    user.setEnabled(false);
    userRepository.save(user);
    credentialRevocationService.revokeForUser(userId);
    auditLogService.record("BLOCK_USER", "USER", userId, null, null);
    // Only a real change is announced: a repeated block would arrive with a new event id.
    if (changed) events.publishAccount(userId, UserLifecycleEvents.BLOCKED);
  }

  @Transactional
  public void unblockUser(String userId) {
    User user = findUser(userId);
    boolean changed = !user.isEnabled();
    user.setEnabled(true);
    userRepository.save(user);
    auditLogService.record("UNBLOCK_USER", "USER", userId, null, null);
    if (changed) events.publishAccount(userId, UserLifecycleEvents.UNBLOCKED);
  }

  @Transactional
  public void changePassword(String userId, String rawPassword, Boolean temporary, String appCode) {
    passwordStrengthService.validateOrThrow(rawPassword);
    User user = findUser(userId);
    String hash = passwordEncoder.encode(rawPassword);
    user.setPasswordHash(hash);
    user.setPasswordChangedAt(
        TemporaryPasswordSupport.changedAtFor(Boolean.TRUE.equals(temporary)));
    userRepository.save(user);
    passwordHistoryService.record(userId, hash);
    credentialRevocationService.revokeForUser(userId);
    auditLogService.record("CHANGE_PASSWORD", "USER", userId, null, null);
  }

  private User findUser(String userId) {
    return userRepository
        .findByUserIdForUpdate(userId)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado"));
  }
}
