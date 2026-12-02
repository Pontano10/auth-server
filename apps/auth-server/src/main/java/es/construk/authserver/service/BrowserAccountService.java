package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.BrowserAccount;
import es.construk.authserver.jpa.entity.OpSession;
import es.construk.authserver.jpa.repository.BrowserAccountRepository;
import es.construk.authserver.jpa.repository.UserPhotoRepository;
import es.construk.authserver.jpa.repository.UserProfileRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.util.TokenDigests;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Accounts that signed in on this browser, for the Google-style chooser of the login page. The
 * browser carries a random identifier in an HttpOnly cookie; the server keeps only its digest
 * and, per account, the latest OP session opened there. A card offers one-click access only while
 * that session is live and within the limits of the application asking; otherwise the person
 * types the password again. Nothing here authenticates on its own: resuming re-checks the OP
 * session, the user's security epoch and the client's session limits.
 */
@Service
public class BrowserAccountService {
  /** HttpOnly, Secure, Path=/: never readable by scripts nor sent to another host. */
  public static final String COOKIE = "__Host-auth-accounts";
  /** Same cookie without the prefix where the server runs without HTTPS (local development). */
  public static final String INSECURE_COOKIE = "auth-accounts";
  /** Cards a browser remembers by default; {@code auth.browser-accounts.max} changes it (1-10). */
  static final int MAX_ACCOUNTS = 5;
  static final Duration LIFETIME = Duration.ofDays(180);
  private static final Pattern WELL_FORMED = Pattern.compile("[A-Za-z0-9_-]{43}");
  private static final SecureRandom RANDOM = new SecureRandom();

  public record Card(
      String id, String name, String username, String initials, boolean photo, boolean signedIn) {}

  /** A live OP session the browser may resume, with the login name of its account. */
  public record Resumed(OpSession session, String username) {}

  private final BrowserAccountRepository accounts;
  private final UserRepository users;
  private final UserProfileRepository profiles;
  private final OpSessionManager opSessions;
  private final SessionSecurityService sessionSecurity;
  private final UserPhotoRepository photos;
  private final boolean secure;
  private final int maxAccounts;

  public BrowserAccountService(
      BrowserAccountRepository accounts,
      UserRepository users,
      UserProfileRepository profiles,
      OpSessionManager opSessions,
      SessionSecurityService sessionSecurity,
      UserPhotoRepository photos,
      Environment environment) {
    this.accounts = accounts;
    this.users = users;
    this.profiles = profiles;
    this.opSessions = opSessions;
    this.sessionSecurity = sessionSecurity;
    this.photos = photos;
    this.maxAccounts =
        Math.clamp(
            environment.getProperty("auth.browser-accounts.max", Integer.class, MAX_ACCOUNTS),
            1,
            10);
    this.secure =
        environment.getProperty("server.servlet.session.cookie.secure", Boolean.class, true);
  }

  /** Records that this browser signed in as the user with this OP session. */
  @Transactional
  public void remember(
      HttpServletRequest request, HttpServletResponse response, String userId, String opSessionId) {
    if (userId == null || opSessionId == null || response == null) return;
    String device = device(request).orElse(null);
    if (device == null) device = newDevice();
    String hash = TokenDigests.digest(device);
    Instant now = Instant.now();
    var existing = accounts.findByDeviceHashAndUserUserId(hash, userId);
    if (existing.isPresent()) {
      var account = existing.get();
      if (opSessionId.equals(account.getOpSessionId())
          && account.getLastUsedAt().isAfter(now.minus(Duration.ofMinutes(1)))) return;
      account.setOpSessionId(opSessionId);
      account.setLastUsedAt(now);
    } else {
      var user = users.findById(userId).orElse(null);
      if (user == null) return;
      var account = new BrowserAccount();
      account.setDeviceHash(hash);
      account.setUser(user);
      account.setOpSessionId(opSessionId);
      account.setLastUsedAt(now);
      accounts.save(account);
      var all = accounts.findByDeviceHashOrderByLastUsedAtDesc(hash);
      if (all.size() > maxAccounts) accounts.deleteAll(all.subList(maxAccounts, all.size()));
    }
    write(response, device, LIFETIME);
  }

  /** The cards of this browser, most recent first; for an unknown browser, none. */
  @Transactional(readOnly = true)
  public List<Card> list(HttpServletRequest request, String clientId) {
    var hash = device(request).map(TokenDigests::digest).orElse(null);
    if (hash == null) return List.of();
    Instant now = Instant.now();
    return accounts.findByDeviceHashOrderByLastUsedAtDesc(hash).stream()
        .filter(a -> a.getUser().isEnabled())
        .map(
            a -> {
              var user = a.getUser();
              String name =
                  profiles
                      .findById(user.getUserId())
                      .map(p -> p.getDisplayName())
                      .filter(v -> v != null && !v.isBlank())
                      .orElse(user.getUsername());
              boolean signedIn = resumable(a, clientId, now).isPresent();
              return new Card(
                  a.getId(),
                  name,
                  user.getUsername(),
                  initials(name),
                  photos.existsById(user.getUserId()),
                  signedIn);
            })
        .toList();
  }

  /**
   * The live OP session behind a card of this browser, still within the client's session limits;
   * empty when the card is not this browser's or the person must sign in again.
   */
  @Transactional(readOnly = true)
  public Optional<Resumed> resume(HttpServletRequest request, String accountId, String clientId) {
    var hash = device(request).map(TokenDigests::digest).orElse(null);
    if (hash == null || accountId == null) return Optional.empty();
    return accounts
        .findByIdAndDeviceHash(accountId, hash)
        .filter(a -> a.getUser().isEnabled())
        .flatMap(
            a ->
                resumable(a, clientId, Instant.now())
                    .map(op -> new Resumed(op, a.getUser().getUsername())));
  }

  /** The picture of a card of this browser; empty for another browser's card or no picture. */
  @Transactional(readOnly = true)
  public Optional<PersonalDataService.Photo> photo(HttpServletRequest request, String accountId) {
    var hash = device(request).map(TokenDigests::digest).orElse(null);
    if (hash == null || accountId == null) return Optional.empty();
    return accounts
        .findByIdAndDeviceHash(accountId, hash)
        .filter(a -> a.getUser().isEnabled())
        .flatMap(a -> photos.findById(a.getUser().getUserId()))
        .map(p -> new PersonalDataService.Photo(p.getContentType(), p.getData()));
  }

  /** Up to two capital letters from the first words of a name («Ana López» → «AL»). */
  public static String initials(String name) {
    if (name == null || name.isBlank()) return "?";
    var letters = new StringBuilder();
    for (String word : name.strip().split("[\\s._@-]+")) {
      if (word.isEmpty()) continue;
      letters.appendCodePoint(Character.toUpperCase(word.codePointAt(0)));
      if (letters.codePointCount(0, letters.length()) == 2) break;
    }
    return letters.isEmpty() ? "?" : letters.toString();
  }

  /** Removes a card from this browser; the account's sessions are not touched. */
  @Transactional
  public boolean forget(HttpServletRequest request, String accountId) {
    var hash = device(request).map(TokenDigests::digest).orElse(null);
    if (hash == null || accountId == null) return false;
    var account = accounts.findByIdAndDeviceHash(accountId, hash);
    account.ifPresent(accounts::delete);
    return account.isPresent();
  }

  private Optional<OpSession> resumable(BrowserAccount account, String clientId, Instant now) {
    return opSessions
        .live(account.getOpSessionId(), account.getUser().getUserId())
        .filter(
            op ->
                !sessionSecurity.exceeded(
                    clientId, op.getAuthenticatedAt(), op.getLastSeenAt(), now));
  }

  private Optional<String> device(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) return Optional.empty();
    String name = cookieName();
    String value = null;
    for (Cookie cookie : cookies) {
      if (!name.equals(cookie.getName())) continue;
      if (value != null) return Optional.empty(); // duplicated: ambiguous, ignore both
      value = cookie.getValue();
    }
    return value != null && WELL_FORMED.matcher(value).matches()
        ? Optional.of(value)
        : Optional.empty();
  }

  private String cookieName() {
    return secure ? COOKIE : INSECURE_COOKIE;
  }

  private void write(HttpServletResponse response, String device, Duration maxAge) {
    var cookie =
        ResponseCookie.from(cookieName(), device)
            .secure(secure)
            .httpOnly(true)
            .path("/")
            .sameSite("Lax")
            .maxAge(maxAge)
            .build();
    response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
  }

  static String newDevice() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
