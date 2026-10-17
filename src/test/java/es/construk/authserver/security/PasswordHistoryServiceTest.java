package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.jpa.entity.PasswordHistory;
import es.construk.authserver.jpa.repository.PasswordHistoryRepository;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class PasswordHistoryServiceTest {

  @Mock private PasswordHistoryRepository historyRepo;

  @InjectMocks private PasswordHistoryService service;

  @Test
  void record_savesHistoryEntry() {
    service.record("user-1", "hash-1");

    ArgumentCaptor<PasswordHistory> captor = ArgumentCaptor.forClass(PasswordHistory.class);
    verify(historyRepo).save(captor.capture());
    PasswordHistory saved = captor.getValue();
    assertEquals("user-1", saved.getUserId());
    assertEquals("hash-1", saved.getPasswordHash());
  }

  @Test
  void recent_delegatesToRepository() {
    List<PasswordHistory> expected =
        List.of(new PasswordHistory(1L, "user-1", "hash-1", Instant.now()));
    when(historyRepo.findTopN("user-1", 5)).thenReturn(expected);

    List<PasswordHistory> result = service.recent("user-1", 5);

    assertEquals(expected, result);
    verify(historyRepo).findTopN("user-1", 5);
  }

  @Test
  void disabledHistoryDoesNotConstructAnInvalidPageRequest() {
    assertEquals(List.of(), service.recent("user", 0));
    org.mockito.Mockito.verifyNoInteractions(historyRepo);
  }

  @Test
  void changingPasswordSeedsMissingCurrentHistoryOnlyOnce() {
    when(historyRepo.existsByUserIdAndPasswordHash("user", "previous")).thenReturn(false, true);
    service.recordChange("user", "previous", "new-1");
    service.recordChange("user", "previous", "new-2");
    var captor = ArgumentCaptor.forClass(PasswordHistory.class);
    org.mockito.Mockito.verify(historyRepo, org.mockito.Mockito.times(3)).save(captor.capture());
    assertEquals(
        List.of("previous", "new-1", "new-2"),
        captor.getAllValues().stream().map(PasswordHistory::getPasswordHash).toList());
  }
}
