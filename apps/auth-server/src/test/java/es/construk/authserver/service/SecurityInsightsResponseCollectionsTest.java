package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class SecurityInsightsResponseCollectionsTest {
  @Test
  void snapshotsAndProtectsListsInAllCollectionBearingResponses() {
    var blockedSource =
        new ArrayList<>(List.of(new SecurityInsightsService.BlockedUser("u1", "user", null)));
    var locksSource =
        new ArrayList<>(
            List.of(
                new SecurityInsightsService.AppLock(
                    "u1", "user", "app", "MFA", Instant.EPOCH, 1)));
    var reasonSource =
        new ArrayList<>(List.of(new SecurityInsightsService.ReasonCount("BAD_PASSWORD", 2)));
    var failuresSource =
        new ArrayList<>(
            List.of(
                new SecurityInsightsService.FailedAttempt(
                    Instant.EPOCH, "u1", "user", "web", "PASSWORD", "BAD_PASSWORD")));
    var deliveriesSource =
        new ArrayList<>(
            List.of(
                new SecurityInsightsService.LogoutDelivery(
                    "d1",
                    Instant.EPOCH,
                    "web",
                    "app",
                    "https://rp.test/logout",
                    "DELIVERED",
                    1,
                    null)));

    var locks = new SecurityInsightsService.Locks(blockedSource, locksSource);
    var failedAttempts =
        new SecurityInsightsService.FailedAttempts(
            Instant.EPOCH, Instant.EPOCH.plusSeconds(60), 1, 0, 10, reasonSource, failuresSource);
    var deliveries = new SecurityInsightsService.LogoutDeliveries(1, 0, 0, deliveriesSource);

    blockedSource.clear();
    locksSource.clear();
    reasonSource.clear();
    failuresSource.clear();
    deliveriesSource.clear();

    assertEquals(1, locks.blockedUsers().size());
    assertEquals(1, locks.appLocks().size());
    assertEquals(1, failedAttempts.byReason().size());
    assertEquals(1, failedAttempts.items().size());
    assertEquals(1, deliveries.items().size());
    assertThrows(UnsupportedOperationException.class, () -> locks.blockedUsers().clear());
    assertThrows(UnsupportedOperationException.class, () -> locks.appLocks().clear());
    assertThrows(UnsupportedOperationException.class, () -> failedAttempts.byReason().clear());
    assertThrows(UnsupportedOperationException.class, () -> failedAttempts.items().clear());
    assertThrows(UnsupportedOperationException.class, () -> deliveries.items().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    var locks = new SecurityInsightsService.Locks(null, null);
    var failedAttempts =
        new SecurityInsightsService.FailedAttempts(
            Instant.EPOCH, Instant.EPOCH, 0, 0, 10, null, null);
    var deliveries = new SecurityInsightsService.LogoutDeliveries(0, 0, 0, null);

    assertNull(locks.blockedUsers());
    assertNull(locks.appLocks());
    assertNull(failedAttempts.byReason());
    assertNull(failedAttempts.items());
    assertNull(deliveries.items());
  }
}
