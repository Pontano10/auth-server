package es.construk.authserver.controller;

import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.service.ActivityInsightsService;
import es.construk.authserver.service.SecurityInsightsService;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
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
  private static final int MAX_NAMES = 200;

  private final ActivityInsightsService insights;
  private final UserRepository users;
  private final SecurityInsightsService security;

  /**
   * Resolves user ids to usernames so tables can show who an action concerns instead of a UUID.
   * Unknown ids are left out; the portal falls back to the id.
   */
  @GetMapping("/user-names")
  public Map<String, String> userNames(@RequestParam String ids) {
    var wanted = Arrays.stream(ids.split(",")).map(String::trim).filter(v -> !v.isEmpty()).distinct().toList();
    if (wanted.size() > MAX_NAMES) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "too_many_ids");
    var out = new HashMap<String, String>();
    users.findAllById(wanted).forEach(u -> out.put(u.getUserId(), u.getUsername()));
    return out;
  }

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

  /** Users blocked globally and per-application temporary locks that are still in force. */
  @GetMapping("/locks")
  public SecurityInsightsService.Locks locks() {
    return security.locks(Instant.now());
  }

  /** Lifts the temporary locks and resets the failure counters of one user. */
  @PostMapping("/locks/{userId}/clear")
  public void clearLocks(@PathVariable String userId) {
    security.clearLocks(userId);
  }

  /** Failed password and MFA attempts, newest first, with a breakdown by reason. */
  @GetMapping("/failed-logins")
  public SecurityInsightsService.FailedAttempts failedLogins(
      @RequestParam(defaultValue = "24h") String range,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "25") int size) {
    ActivityInsightsService.Range parsed;
    try {
      parsed = ActivityInsightsService.Range.parse(range);
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_range");
    }
    return security.failures(parsed, page, size, Instant.now());
  }

  /** Sign-in attempts of one user, newest first. */
  @GetMapping("/users/{userId}/logins")
  public java.util.List<SecurityInsightsService.UserLogin> userLogins(
      @PathVariable String userId, @RequestParam(defaultValue = "25") int limit) {
    return security.userLogins(userId, limit);
  }

  /** Back-channel logout notices to applications; {@code state} is DELIVERED, RETRYING or DEAD. */
  @GetMapping("/logout-deliveries")
  public SecurityInsightsService.LogoutDeliveries logoutDeliveries(
      @RequestParam(required = false) String state, @RequestParam(defaultValue = "50") int limit) {
    return security.logoutDeliveries(state, limit);
  }
}
