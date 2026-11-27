package es.construk.authserver.service;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.exception.NotImplementedException;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpSession;
import java.time.Instant;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import lombok.Value;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Slf4j
@Service
@RequiredArgsConstructor
public class MfaService {

  public static final String ATTR_NOTIFICATION = "mfa.notification";
  public static final String ATTR_EXP = "mfa.exp";
  public static final String ATTR_METHOD = "mfa.method";
  public static final String ATTR_CELL = "mfa.cell";
  public static final String ATTR_ATTEMPTS = "mfa.attempts";
  public static final String ATTR_MASK = "mfa.mask";
  private static final String ATTR_LAST_SENT = "mfa.last_sent";

  private final IdentityMailService notifications;
  private final CoordinateCardService cardService;
  private final TotpService totp;

  private static final long EXP_SECONDS = 180; // 3 minutos
  private static final int MAX_ATTEMPTS = 5;

  @Value
  public static class MfaChallenge {
    MfaMethod method;
    String maskedDestination; // email enmascarado (si aplica)
    String cell; // para COORDINATE_CARD
    long expEpoch; // epoch seconds
  }

  public MfaChallenge startChallenge(
      HttpSession session, MfaMethod method, String emailReal, String userId) {
    synchronized (es.construk.authserver.web.FlowSession.lock(session)) {
      // A mailed code costs a message and a new card cell narrows the guess: both wait between
      // challenges. Switching to the authenticator app, or the next factor of a cumulative
      // sign-in after one, never waits.
      boolean paced = method == MfaMethod.EMAIL_CODE || method == MfaMethod.COORDINATE_CARD;
      Instant lastSent = (Instant) session.getAttribute(ATTR_LAST_SENT);
      if (paced
          && lastSent != null
          && lastSent.plusSeconds(30).isAfter(Instant.now())) {
        throw new ResponseStatusException(
            HttpStatus.TOO_MANY_REQUESTS, "Espere antes de solicitar otro reto");
      }
      var challenge = createChallenge(session, method, emailReal, userId);
      if (paced) session.setAttribute(ATTR_LAST_SENT, Instant.now());
      return challenge;
    }
  }

  private MfaChallenge createChallenge(
      HttpSession session, MfaMethod method, String emailReal, String userId) {
    Objects.requireNonNull(method, "MFA method is required");
    clear(session);
    session.setAttribute(ATTR_METHOD, method);
    session.setAttribute(ATTR_ATTEMPTS, 0);
    Instant exp = Instant.now().plusSeconds(EXP_SECONDS);
    session.setAttribute(ATTR_EXP, exp);

    switch (method) {
      case EMAIL_CODE -> {
        if (emailReal == null || emailReal.isBlank()) {
          clear(session);
          throw new ResponseStatusException(
              HttpStatus.CONFLICT, "MFA requiere una dirección de correo");
        }
        String mask = maskEmail(emailReal);
        try {
          String origin = (String) session.getAttribute(PreAuthContext.ORIGIN_CLIENT);
          String notification =
              origin == null
                  ? notifications.createMfa(userId, emailReal, exp)
                  : notifications.createMfa(userId, emailReal, exp, origin);
          session.setAttribute(ATTR_NOTIFICATION, notification);
          session.setAttribute(ATTR_MASK, mask);
        } catch (RuntimeException ex) {
          clear(session);
          log.warn("Could not queue MFA notification");
          throw new ResponseStatusException(
              HttpStatus.SERVICE_UNAVAILABLE, "No se pudo preparar el codigo");
        }
        return new MfaChallenge(method, mask, null, exp.getEpochSecond());
      }
      case COORDINATE_CARD -> {
        String cell = cardService.randomCell(userId);
        session.setAttribute(ATTR_CELL, cell);
        return new MfaChallenge(method, null, cell, exp.getEpochSecond());
      }
      case TOTP -> {
        return new MfaChallenge(method, null, null, exp.getEpochSecond());
      }
      case NONE -> {
        clear(session);
        throw new ResponseStatusException(
            HttpStatus.CONFLICT, "MFA requerido sin método configurado");
      }
      default -> throw new NotImplementedException("Método MFA no soportado: " + method);
    }
  }

  /** Lee el reto actual sin regenerarlo (para /mfa/status). */
  public MfaChallenge currentChallenge(HttpSession session) {
    if (session == null) return null;
    synchronized (es.construk.authserver.web.FlowSession.lock(session)) {
      MfaMethod method = (MfaMethod) session.getAttribute(ATTR_METHOD);
      Instant exp = (Instant) session.getAttribute(ATTR_EXP);
      String mask = (String) session.getAttribute(ATTR_MASK);
      String cell = (String) session.getAttribute(ATTR_CELL);
      if (method == null || exp == null || !exp.isAfter(Instant.now())) return null;
      return new MfaChallenge(method, mask, cell, exp.getEpochSecond());
    }
  }

  public boolean verify(HttpSession session, String input, String userId) {
    if (session == null || input == null || input.length() > 128) return false;
    synchronized (es.construk.authserver.web.FlowSession.lock(session)) {
      String code = input.strip();

      Instant exp = (Instant) session.getAttribute(ATTR_EXP);
      if (exp == null || !exp.isAfter(Instant.now())) {
        clear(session);
        return false;
      }
      MfaMethod method = (MfaMethod) session.getAttribute(ATTR_METHOD);
      if (method == null) return false;

      boolean ok = false;
      switch (method) {
        case EMAIL_CODE -> {
          String id = (String) session.getAttribute(ATTR_NOTIFICATION);
          ok = id != null && notifications.verifyMfa(id, userId, code);
        }
        case COORDINATE_CARD -> {
          String cell = (String) session.getAttribute(ATTR_CELL);
          ok = cell != null && cardService.verifyCell(userId, cell, code);
        }
        case TOTP -> ok = totp.verifyLogin(userId, code);
        default -> {
          return false;
        }
      }

      int attempts = (int) session.getAttribute(ATTR_ATTEMPTS);
      if (!ok) {
        if (attempts + 1 >= MAX_ATTEMPTS) {
          clear(session);
          return false;
        }
        session.setAttribute(ATTR_ATTEMPTS, attempts + 1);
        return false;
      }

      clear(session); // one-shot
      // A proven factor ends the pause: the next factor of a cumulative sign-in starts at once.
      session.removeAttribute(ATTR_LAST_SENT);
      return true;
    }
  }

  private static String maskEmail(String email) {
    if (email == null || !email.contains("@")) return "****";
    String[] p = email.split("@", 2);
    String u = p[0], d = p[1];
    String um =
        u.isEmpty() ? "****" : u.length() <= 2 ? u.charAt(0) + "*" : u.substring(0, 2) + "****";
    String dm = d.length() <= 3 ? "***" : d.substring(0, 1) + "***" + d.substring(d.length() - 2);
    return um + "@" + dm;
  }

  public void clear(HttpSession s) {
    if (s == null) return;
    notifications.cancel((String) s.getAttribute(ATTR_NOTIFICATION));
    s.removeAttribute(ATTR_NOTIFICATION);
    s.removeAttribute(ATTR_CELL);
    s.removeAttribute(ATTR_EXP);
    s.removeAttribute(ATTR_METHOD);
    s.removeAttribute(ATTR_ATTEMPTS);
    s.removeAttribute(ATTR_MASK);
  }
}
