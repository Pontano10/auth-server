package es.construk.authserver.controller;

import es.construk.authserver.service.ActivityInsightsService;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Read-only aggregates for the portal's overview. Global data, so superadmins only. */
@RestController
@RequestMapping("/admin/superadmin/insights")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminInsightsController {
  private final ActivityInsightsService insights;

  /** {@code range} is one of 24h (hourly buckets), 7d or 30d (daily buckets). */
  @GetMapping("/activity")
  public ActivityInsightsService.Activity activity(
      @RequestParam(defaultValue = "24h") String range) {
    ActivityInsightsService.Range parsed;
    try {
      parsed = ActivityInsightsService.Range.parse(range);
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_range");
    }
    return insights.activity(parsed, Instant.now());
  }
}
