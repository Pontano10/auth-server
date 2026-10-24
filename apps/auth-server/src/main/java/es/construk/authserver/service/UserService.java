package es.construk.authserver.service;

import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class UserService {

  private final UserRepository userRepo;
  private final PasswordEncoder passwordEncoder;
  private final PasswordHistoryService passwordHistoryService;
  private final AuthorizationRevocationService credentialRevocationService;
  private final AccountSecurityService accountSecurityService;
  private final PasswordStrengthService passwordStrengthService;

  @Transactional
  public boolean changePassword(
      String userId, String clientId, String oldPassword, String newPassword) {
    var user =
        userRepo
            .findByUserIdForUpdate(userId)
            .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado"));
    if (!user.isEnabled()
        || oldPassword == null
        || oldPassword.length() > 256
        || !passwordEncoder.matches(oldPassword, user.getPasswordHash())) return false;
    passwordStrengthService.validateOrThrow(newPassword);
    accountSecurityService.validateNewPasswordAgainstHistory(
        userId, clientId, newPassword, passwordEncoder);
    String previousHash = user.getPasswordHash();
    user.setPasswordHash(passwordEncoder.encode(newPassword));
    user.setPasswordChangedAt(Instant.now());
    userRepo.save(user);
    passwordHistoryService.recordChange(userId, previousHash, user.getPasswordHash());
    credentialRevocationService.revokeForUser(userId);
    return true;
  }
}
