package es.construk.authserver.service;

import es.construk.authserver.data.RecordCopies;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/**
 * What an operator needs to chase unauthorized access: who is locked or blocked right now, and
 * which sign-in attempts failed. Reads the login events and per-application state the server
 * already keeps; no IP or user agent leaves here (only their hashes are stored anyway).
 */
@Service
@RequiredArgsConstructor
public class SecurityInsightsService {
  static final int MAX_PAGE_SIZE = 100;

  public record BlockedUser(String userId, String username, String email) {}

  public record AppLock(
      String userId,
      String username,
      String appCode,
      String kind,
      Instant until,
      int attempts) {}

  public record Locks(List<BlockedUser> blockedUsers, List<AppLock> appLocks) {
    public Locks {
      blockedUsers = RecordCopies.immutableList(blockedUsers);
      appLocks = RecordCopies.immutableList(appLocks);
    }
  }

  public record FailedAttempt(
      Instant at, String userId, String username, String clientId, String kind, String reason) {}

  /** The IP is in the clear on purpose: it is what a legal claim needs. Reading it is audited. */
  public record UserLogin(
      Instant at,
      String kind,
      boolean success,
      String reason,
      String clientId,
      String ipAddress,
      String browser) {}

  public record LogoutDelivery(
      String id,
      Instant createdAt,
      String clientId,
      String appCode,
      String target,
      String state,
      int attempts,
      String lastError) {}

  public record LogoutDeliveries(
      long delivered, long retrying, long dead, List<LogoutDelivery> items) {
    public LogoutDeliveries {
      items = RecordCopies.immutableList(items);
    }
  }

  public record ReasonCount(String reason, long count) {}

  public record FailedAttempts(
      Instant from,
      Instant to,
      long total,
      int page,
      int size,
      List<ReasonCount> byReason,
      List<FailedAttempt> items) {
    public FailedAttempts {
      byReason = RecordCopies.immutableList(byReason);
      items = RecordCopies.immutableList(items);
    }
  }

  @PersistenceContext private EntityManager em;

  private final UserRepository users;
  private final UserAppStateRepository states;
  private final AuditLogService audit;
  private final ClientRepository clients;
  private final ObjectMapper json;

  @Transactional(readOnly = true)
  public Locks locks(Instant now) {
    var blocked =
        users.findAll().stream()
            .filter(u -> !u.isEnabled())
            .map(u -> new BlockedUser(u.getUserId(), u.getUsername(), u.getEmail()))
            .toList();
    @SuppressWarnings("unchecked")
    List<Object[]> rows =
        em.createQuery(
                "select s.id.userId, a.code, s.lockPwdUntil, s.lockMfaUntil, s.pwdAttempts, s.mfaAttempts"
                    + " from UserAppState s, App a where a.id = s.id.appId"
                    + " and (s.lockPwdUntil > :now or s.lockMfaUntil > :now) order by a.code")
            .setParameter("now", now)
            .getResultList();
    var names = usernames(rows.stream().map(r -> (String) r[0]).collect(Collectors.toSet()));
    var out = new java.util.ArrayList<AppLock>();
    for (Object[] r : rows) {
      String userId = (String) r[0];
      String app = (String) r[1];
      Optional.ofNullable((Instant) r[2])
          .filter(until -> until.isAfter(now))
          .ifPresent(
              until -> out.add(new AppLock(userId, names.get(userId), app, "PASSWORD", until, (Integer) r[4])));
      Optional.ofNullable((Instant) r[3])
          .filter(until -> until.isAfter(now))
          .ifPresent(
              until -> out.add(new AppLock(userId, names.get(userId), app, "MFA", until, (Integer) r[5])));
    }
    return new Locks(blocked, out);
  }

  /** Lifts every temporary lock and resets the failure counters of one user, in all applications. */
  @Transactional
  public int clearLocks(String userId) {
    int touched = states.clearAllFailures(userId);
    audit.record("CLEAR_LOCKS", "USER", userId, null, null);
    return touched;
  }

  @Transactional(readOnly = true)
  public FailedAttempts failures(ActivityInsightsService.Range range, int page, int size, Instant now) {
    int pageSize = Math.min(Math.max(size, 1), MAX_PAGE_SIZE);
    int pageNo = Math.max(page, 0);
    Instant from = now.minus(range.length());
    String where =
        " from AuthLoginEvent e where e.success = false and e.kind in"
            + " (es.construk.authserver.jpa.entity.AuthEventKind.PASSWORD,"
            + " es.construk.authserver.jpa.entity.AuthEventKind.MFA)"
            + " and e.createdAt >= :a and e.createdAt < :b";
    long total =
        em.createQuery("select count(e)" + where, Long.class)
            .setParameter("a", from)
            .setParameter("b", now)
            .getSingleResult();
    @SuppressWarnings("unchecked")
    List<Object[]> reasons =
        em.createQuery("select e.reason, count(e)" + where + " group by e.reason order by count(e) desc")
            .setParameter("a", from)
            .setParameter("b", now)
            .getResultList();
    @SuppressWarnings("unchecked")
    List<Object[]> rows =
        em.createQuery(
                "select e.createdAt, e.userId, e.clientId, e.kind, e.reason"
                    + where
                    + " order by e.createdAt desc, e.id desc")
            .setParameter("a", from)
            .setParameter("b", now)
            .setFirstResult(pageNo * pageSize)
            .setMaxResults(pageSize)
            .getResultList();
    var names =
        usernames(
            rows.stream().map(r -> (String) r[1]).filter(Objects::nonNull).collect(Collectors.toSet()));
    var items =
        rows.stream()
            .map(
                r ->
                    new FailedAttempt(
                        (Instant) r[0],
                        (String) r[1],
                        names.get((String) r[1]),
                        (String) r[2],
                        String.valueOf(r[3]),
                        (String) r[4]))
            .toList();
    var byReason =
        reasons.stream()
            .map(r -> new ReasonCount(Objects.requireNonNullElse((String) r[0], "UNKNOWN"), (Long) r[1]))
            .toList();
    return new FailedAttempts(from, now, total, pageNo, pageSize, byReason, items);
  }

  /** Sign-in attempts of one user, newest first (the server keeps them for 180 days). */
  @Transactional
  public List<UserLogin> userLogins(String userId, int limit) {
    @SuppressWarnings("unchecked")
    List<Object[]> rows =
        em.createQuery(
                "select e.createdAt, e.kind, e.success, e.reason, e.clientId, e.ipAddress, e.userAgent"
                    + " from AuthLoginEvent e"
                    + " where e.userId = :u order by e.createdAt desc, e.id desc")
            .setParameter("u", userId)
            .setMaxResults(Math.min(Math.max(limit, 1), MAX_PAGE_SIZE))
            .getResultList();
    audit.record("VIEW_LOGIN_HISTORY", "USER", userId, null, "limit=" + limit);
    return rows.stream()
        .map(
            r ->
                new UserLogin(
                    (Instant) r[0],
                    String.valueOf(r[1]),
                    (Boolean) r[2],
                    (String) r[3],
                    (String) r[4],
                    (String) r[5],
                    es.construk.authserver.web.BrowserLabel.of((String) r[6])))
        .toList();
  }

  /**
   * Back-channel logout notices sent to applications, newest first. A notice that is still pending
   * after its first attempt counts as retrying; suppressed ones count as delivered.
   */
  @Transactional(readOnly = true)
  public LogoutDeliveries logoutDeliveries(String state, int limit) {
    String type = BackchannelLogoutService.TYPE;
    long delivered = countOutbox(type, "e.status in ('DELIVERED','SUPPRESSED')");
    long retrying = countOutbox(type, "e.status = 'PENDING' and e.attempts > 0");
    long dead = countOutbox(type, "e.status = 'DEAD'");
    String filter =
        switch (state == null ? "" : state) {
          case "DELIVERED" -> " and e.status in ('DELIVERED','SUPPRESSED')";
          case "RETRYING" -> " and e.status = 'PENDING' and e.attempts > 0";
          case "DEAD" -> " and e.status = 'DEAD'";
          default -> "";
        };
    @SuppressWarnings("unchecked")
    List<Object[]> rows =
        em.createQuery(
                "select e.id, e.createdAt, e.payload, e.status, e.attempts, e.lastError"
                    + " from OutboxEvent e where e.eventType = :t"
                    + filter
                    + " order by e.createdAt desc, e.id desc")
            .setParameter("t", type)
            .setMaxResults(Math.min(Math.max(limit, 1), MAX_PAGE_SIZE))
            .getResultList();
    var items = new java.util.ArrayList<LogoutDelivery>();
    for (Object[] r : rows) {
      String clientId = null;
      String target = null;
      try {
        var payload = json.readValue((String) r[2], BackchannelLogoutService.Payload.class);
        clientId = payload.clientId();
        target = payload.uri();
      } catch (RuntimeException ignored) {
        // Payload may have been erased; the notice is still listed.
      }
      String appCode =
          clientId == null
              ? null
              : clients.findById(clientId).map(c -> c.getApp().getCode()).orElse(null);
      String status = (String) r[3];
      String shown =
          "DEAD".equals(status)
              ? "DEAD"
              : "PENDING".equals(status) ? "RETRYING" : "DELIVERED";
      items.add(
          new LogoutDelivery(
              (String) r[0], (Instant) r[1], clientId, appCode, target, shown, (Integer) r[4], (String) r[5]));
    }
    return new LogoutDeliveries(delivered, retrying, dead, items);
  }

  private long countOutbox(String type, String condition) {
    return em.createQuery(
            "select count(e) from OutboxEvent e where e.eventType = :t and " + condition, Long.class)
        .setParameter("t", type)
        .getSingleResult();
  }

  private Map<String, String> usernames(Set<String> ids) {
    if (ids.isEmpty()) return new HashMap<>();
    return users.findAllById(ids).stream().collect(Collectors.toMap(User::getUserId, User::getUsername));
  }
}
