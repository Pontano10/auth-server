package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ActivityInsightsResponseCollectionsTest {
  @Test
  void snapshotsAndProtectsSeriesAndAttentionLists() {
    var seriesSource = new ArrayList<>(List.of(new ActivityInsightsService.Bucket(Instant.EPOCH, 2, 1)));
    var attentionSource =
        new ArrayList<>(List.of(new ActivityInsightsService.Attention("OUTBOX_DEAD", "danger", 1, "/app/notifications")));
    var activity =
        new ActivityInsightsService.Activity(
            Instant.EPOCH,
            Instant.EPOCH.plusSeconds(60),
            "hour",
            new ActivityInsightsService.Totals(0, 0, 0, 0, 0, 0, 0),
            new ActivityInsightsService.Totals(0, 0, 0, 0, 0, 0, 0),
            0,
            seriesSource,
            attentionSource);

    seriesSource.clear();
    attentionSource.clear();

    assertEquals(1, activity.series().size());
    assertEquals(1, activity.attention().size());
    assertThrows(UnsupportedOperationException.class, () -> activity.series().clear());
    assertThrows(UnsupportedOperationException.class, () -> activity.attention().clear());
  }

  @Test
  void preservesNullCollectionComponents() {
    var activity =
        new ActivityInsightsService.Activity(
            Instant.EPOCH,
            Instant.EPOCH,
            "hour",
            null,
            null,
            0,
            null,
            null);

    assertNull(activity.series());
    assertNull(activity.attention());
  }
}
