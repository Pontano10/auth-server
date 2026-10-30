package es.construk.authserver.service;

import es.construk.authserver.data.RecordCopies;
import es.construk.authserver.jpa.entity.Key;
import es.construk.authserver.jpa.repository.OutboxEventRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Read-only activity summary for the portal's Resumen page. Everything is aggregated from the
 * login events, successful logins, tokens, OP sessions, outbox and signing keys the server already
 * keeps, and covers at most the 180-day retention window. No personal data leaves here: only
 * counts and bucket timestamps.
 */
@Service
@RequiredArgsConstructor
public class ActivityInsightsService {
  /** Series are bucketed in Java, so the number of rows read per series is capped. */
  static final int MAX_SERIES_ROWS = 100_000;

  public enum Range {
    DAY(Duration.ofHours(24), ChronoUnit.HOURS),
    WEEK(Duration.ofDays(7), ChronoUnit.DAYS),
    MONTH(Duration.ofDays(30), ChronoUnit.DAYS);

    final Duration length;
    final ChronoUnit bucket;

    Range(Duration length, ChronoUnit bucket) {
      this.length = length;
      this.bucket = bucket;
    }

    public Duration length() {
      return length;
    }

    public static Range parse(String value) {
      return switch (value == null ? "24h" : value) {
        case "24h" -> DAY;
        case "7d" -> WEEK;
        case "30d" -> MONTH;
        default -> throw new IllegalArgumentException("invalid_range");
      };
    }
  }

  /** Counters for one period. */
  public record Totals(
      long loginsOk,
      long activeUsers,
      long passwordFailures,
      long mfaFailures,
      long lockouts,
      long tokensIssued,
      long refreshReuse) {}

  public record Bucket(Instant start, long loginsOk, long failures) {}

  /** Something an operator should look at, with the portal route that explains it. */
  public record Attention(String code, String severity, long count, String link) {}

  public record Activity(
      Instant from,
      Instant to,
      String bucket,
      Totals current,
      Totals previous,
      long openSessions,
      List<Bucket> series,
      List<Attention> attention) {
    public Activity {
      series = RecordCopies.immutableList(series);
      attention = RecordCopies.immutableList(attention);
    }
  }

  @PersistenceContext private EntityManager em;

  private final OutboxEventRepository outbox;
  private final AdminKeyService keys;

  @Transactional(readOnly = true)
  public Activity activity(Range range, Instant now) {
    Instant from = now.minus(range.length);
    Instant previousFrom = from.minus(range.length);
    return new Activity(
        from,
        now,
        range.bucket == ChronoUnit.HOURS ? "hour" : "day",
        totals(from, now),
        totals(previousFrom, from),
        openSessions(now),
        series(range, from, now),
        attention(now));
  }

  private Totals totals(Instant from, Instant to) {
    long ok = count("select count(l) from AuthSuccessLogin l where l.at >= :a and l.at < :b", from, to);
    long users =
        count(
            "select count(distinct l.userId) from AuthSuccessLogin l where l.at >= :a and l.at < :b",
            from,
            to);
    long pwd =
        count(
            "select count(e) from AuthLoginEvent e where e.kind = es.construk.authserver.jpa.entity.AuthEventKind.PASSWORD"
                + " and e.success = false and e.createdAt >= :a and e.createdAt < :b",
            from,
            to);
    long mfa =
        count(
            "select count(e) from AuthLoginEvent e where e.kind = es.construk.authserver.jpa.entity.AuthEventKind.MFA"
                + " and e.success = false and e.createdAt >= :a and e.createdAt < :b",
            from,
            to);
    long locked =
        count(
            "select count(e) from AuthLoginEvent e where e.success = false and e.reason = 'LOCKED'"
                + " and e.createdAt >= :a and e.createdAt < :b",
            from,
            to);
    long tokens = count("select count(t) from Token t where t.createdAt >= :a and t.createdAt < :b", from, to);
    long reuse =
        count(
            "select count(t) from Token t where t.reuseDetected = true and t.createdAt >= :a and t.createdAt < :b",
            from,
            to);
    return new Totals(ok, users, pwd, mfa, locked, tokens, reuse);
  }

  private long openSessions(Instant now) {
    return em.createQuery(
            "select count(s) from OpSession s where s.revokedAt is null and s.expiresAt > :now"
                + " and s.absoluteExpiresAt > :now",
            Long.class)
        .setParameter("now", now)
        .getSingleResult();
  }

  private List<Bucket> series(Range range, Instant from, Instant to) {
    Instant first = from.truncatedTo(range.bucket);
    Map<Instant, long[]> buckets = new TreeMap<>();
    for (Instant t = first; t.isBefore(to); t = t.plus(1, range.bucket))
      buckets.put(t, new long[2]);
    for (Instant at :
        times("select l.at from AuthSuccessLogin l where l.at >= :a and l.at < :b order by l.at", from, to)) {
      buckets.get(at.truncatedTo(range.bucket))[0]++;
    }
    for (Instant at :
        times(
            "select e.createdAt from AuthLoginEvent e where e.success = false and e.kind in"
                + " (es.construk.authserver.jpa.entity.AuthEventKind.PASSWORD,"
                + " es.construk.authserver.jpa.entity.AuthEventKind.MFA)"
                + " and e.createdAt >= :a and e.createdAt < :b order by e.createdAt",
            from,
            to)) {
      buckets.get(at.truncatedTo(range.bucket))[1]++;
    }
    var out = new ArrayList<Bucket>(buckets.size());
    buckets.forEach((start, cell) -> out.add(new Bucket(start, cell[0], cell[1])));
    return out;
  }

  private List<Attention> attention(Instant now) {
    var out = new ArrayList<Attention>();
    long dead = outbox.countByStatus("DEAD");
    if (dead > 0) out.add(new Attention("OUTBOX_DEAD", "danger", dead, "/app/notifications"));
    long lockedAccounts =
        em.createQuery(
                "select count(s) from UserAppState s where s.lockPwdUntil > :now or s.lockMfaUntil > :now",
                Long.class)
            .setParameter("now", now)
            .getSingleResult();
    if (lockedAccounts > 0) out.add(new Attention("ACCOUNTS_LOCKED", "warn", lockedAccounts, "/app/access"));
    long retirable =
        keys.listKeys().stream()
            .filter(Key::isPublished)
            .filter(k -> !k.isActive())
            .filter(k -> {
              Instant at = keys.retirableAt(k);
              return at != null && !now.isBefore(at);
            })
            .count();
    if (retirable > 0) out.add(new Attention("KEYS_RETIRABLE", "info", retirable, "/app/security"));
    return out;
  }

  private long count(String jpql, Instant a, Instant b) {
    return em.createQuery(jpql, Long.class).setParameter("a", a).setParameter("b", b).getSingleResult();
  }

  private List<Instant> times(String jpql, Instant a, Instant b) {
    return em.createQuery(jpql, Instant.class)
        .setParameter("a", a)
        .setParameter("b", b)
        .setMaxResults(MAX_SERIES_ROWS)
        .getResultList();
  }
}
