package es.construk.authserver.security;

import es.construk.authserver.jpa.entity.PasswordHistory;
import es.construk.authserver.jpa.repository.PasswordHistoryRepository;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class PasswordHistoryService {
  private final PasswordHistoryRepository historyRepo;

  @Transactional
  public void record(String userId, String passwordHash) {
    historyRepo.save(new PasswordHistory(null, userId, passwordHash, null));
  }

  /**
   * Seed missing current history once, then record the replacement. Both commit with the change.
   */
  @Transactional
  public void recordChange(String userId, String previousHash, String nextHash) {
    if (!historyRepo.existsByUserIdAndPasswordHash(userId, previousHash))
      record(userId, previousHash);
    record(userId, nextHash);
  }

  @Transactional(readOnly = true)
  public List<PasswordHistory> recent(String userId, int limit) {
    if (limit <= 0) return List.of();
    return historyRepo.findTopN(userId, limit);
  }
}
