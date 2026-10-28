package es.construk.authserver.service;

import es.construk.authserver.config.FactorRecoveryProperties;
import es.construk.authserver.data.response.CoordinateCardGenerateResponse;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.RecoveryCodeProofs;
import es.construk.authserver.service.mail.IdentityMailService;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class FactorRecoveryService {
  private static final SecureRandom RANDOM = new SecureRandom();
  private final UserRepository users;
  private final UserRoleRepository roles;
  private final FactorRecoveryCodeRepository codes;
  private final FactorRecoveryApprovalRepository approvals;
  private final FactorRecoveryProperties settings;
  private final RecoveryCodeProofs proofs;
  private final RecentIdentityAuthentication recent;
  private final AdminCoordinateCardService cards;
  private final CoordinateCardMetaRepository cardMetadata;
  private final UserTotpRepository totps;
  private final AuthorizationRevocationService revocation;
  private final IdentityMailService mail;
  private final EmailIdentityService emails;
  private final AuditLogService audit;

  public record Status(long remaining, Instant issuedAt) {}

  public record Issued(List<String> codes, Instant expiresAt) {
    public Issued {
      codes = List.copyOf(codes);
    }

    @Override
    public List<String> codes() {
      return List.copyOf(codes);
    }

    @Override
    public String toString() {
      return "RecoveryCodes[redacted]";
    }
  }

  public record Approval(
      String requestId,
      String requesterId,
      String evidenceReference,
      String replacementEmail,
      Instant expiresAt) {}

  public record Replacement(
      CoordinateCardGenerateResponse card, boolean emailChanged, boolean sessionsRevoked) {
    @Override
    public String toString() {
      return "FactorReplacement[redacted]";
    }
  }

  public Status status(String id) {
    var user = locked(id);
    return new Status(
        codes.countByUserIdAndConsumedAtIsNullAndExpiresAtAfter(id, Instant.now()),
        user.getFactorRecoveryIssuedAt());
  }

  public Issued generate(String id) {
    enabled();
    var user = locked(id);
    recent.requireMfa(id, false);
    var now = Instant.now();
    if (user.getFactorRecoveryIssuedAt() != null
        && user.getFactorRecoveryIssuedAt().plusSeconds(60).isAfter(now))
      throw new ResponseStatusException(
          HttpStatus.TOO_MANY_REQUESTS, "Espere antes de regenerar códigos");
    codes.deleteByUserId(id);
    approvals.deleteById(id);
    var batch = UUID.randomUUID().toString();
    var expires = now.plusSeconds(settings.getCodeLifetimeDays() * 86400L);
    List<String> plain = new ArrayList<>();
    for (int i = 0; i < settings.getCodeCount(); i++) {
      byte[] random = new byte[16];
      RANDOM.nextBytes(random);
      String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
      var c = new FactorRecoveryCode();
      c.setId(UUID.randomUUID().toString());
      c.setUserId(id);
      c.setBatchId(batch);
      c.setDigest(proofs.digest(id, batch, c.getId(), secret));
      c.setExpiresAt(expires);
      codes.save(c);
      plain.add(c.getId() + "." + secret);
    }
    user.setFactorRecoveryIssuedAt(now);
    resetFailures(user);
    audit.record("FACTOR_RECOVERY_CODES_GENERATED", "USER", id, null, batch);
    mail.factorChanged(user);
    return new Issued(List.copyOf(plain), expires);
  }

  /** Public caller already proved password in its browser transaction. False commits the budget. */
  public boolean consume(String id, String credential) {
    if (!settings.isEnabled()) return false;
    var user = locked(id);
    var now = Instant.now();
    if (!user.isEnabled()
        || (user.getFactorRecoveryLockedUntil() != null
            && user.getFactorRecoveryLockedUntil().isAfter(now))) return false;
    if (user.getFactorRecoveryLockedUntil() != null) resetFailures(user);
    FactorRecoveryCode c = null;
    if (credential != null
        && credential.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{22}"))
      c = codes.findById(credential.substring(0, 36)).orElse(null);
    boolean valid =
        c != null
            && id.equals(c.getUserId())
            && c.getConsumedAt() == null
            && c.getExpiresAt().isAfter(now)
            && MessageDigest.isEqual(
                c.getDigest().getBytes(StandardCharsets.US_ASCII),
                proofs
                    .digest(id, c.getBatchId(), c.getId(), credential.substring(37))
                    .getBytes(StandardCharsets.US_ASCII));
    if (!valid) {
      int failures = user.getFactorRecoveryFailures() + 1;
      user.setFactorRecoveryFailures(failures);
      if (failures >= 5) user.setFactorRecoveryLockedUntil(now.plusSeconds(900));
      audit.record("FACTOR_RECOVERY_REJECTED", "USER", id, null, null);
      return false;
    }
    c.setConsumedAt(now);
    resetFailures(user);
    audit.record("FACTOR_RECOVERY_CODE_USED", "USER", id, null, c.getId());
    return true;
  }

  /** The caller holds the user gate and has committed a replacement UV credential. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void invalidateForPasskeyChange(String id) {
    codes.deleteByUserId(id);
    approvals.deleteById(id);
  }

  public CoordinateCardGenerateResponse replaceOwnCard(String id) {
    enabled();
    var user = locked(id);
    if ("WEBAUTHN".equals(user.getMfaMethod()))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "La garantía passkey requiere su procedimiento específico");
    recent.requireMfa(id, false);
    return replace(user, id);
  }

  public Approval request(String id, String reference, String replacementEmail) {
    enabled();
    String actor = recent.requireMfa(id, true);
    superadmin(actor);
    if (actor.equals(id)) throw forbidden();
    lockOrdered(List.of(actor, id));
    var user = locked(id);
    if ("WEBAUTHN".equals(user.getMfaMethod()))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "La garantía passkey requiere su procedimiento específico");
    recent.requireMfa(id, true);
    superadmin(actor);
    if (reference == null || !reference.matches("[A-Za-z0-9._:/-]{3,120}"))
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Referencia de evidencia requerida");
    if (TotpService.METHOD.equals(user.getMfaMethod())) {
      if (replacementEmail != null || !IdentityMailService.mailbox(user.getEmail()))
        throw new ResponseStatusException(
            HttpStatus.CONFLICT,
            "La app autenticadora se repone como código por correo: la cuenta necesita un correo"
                + " válido y no admite correo nuevo en este paso");
    } else if (replacementEmail != null || "EMAIL_CODE".equalsIgnoreCase(user.getMfaMethod())) {
      if (!EmailIdentityService.emailFactor(user))
        throw new ResponseStatusException(
            HttpStatus.CONFLICT, "No hay un factor de correo que reponer");
      if (!user.isEnabled()
          || !IdentityMailService.mailbox(replacementEmail)
          || Objects.equals(user.getEmail(), replacementEmail))
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "Indique otro correo válido para reponer el factor");
    } else {
      recoverable(user);
    }
    var a = new FactorRecoveryApproval();
    a.setReplacementEmail(replacementEmail);
    a.setUserId(id);
    a.setRequestId(UUID.randomUUID().toString());
    a.setRequesterId(actor);
    a.setRequesterEpoch(locked(actor).getSecurityEpoch());
    a.setTargetEpoch(user.getSecurityEpoch());
    a.setEvidenceReference(reference);
    a.setExpiresAt(Instant.now().plusSeconds(900));
    approvals.save(a);
    audit.record("FACTOR_RECOVERY_REQUESTED", "USER", id, null, a.getRequestId());
    return describe(a);
  }

  public Approval pending(String id) {
    String actor = recent.requireMfa(id, true);
    superadmin(actor);
    var a = approvals.findById(id).orElseThrow(FactorRecoveryService::forbidden);
    return describe(a);
  }

  private Approval describe(FactorRecoveryApproval a) {
    return new Approval(
        a.getRequestId(),
        a.getRequesterId(),
        a.getEvidenceReference(),
        a.getReplacementEmail(),
        a.getExpiresAt());
  }

  public Replacement approve(String id, String requestId) {
    enabled();
    String actor = recent.requireMfa(id, true);
    superadmin(actor);
    String requester = approvals.requester(id);
    if (requester == null || actor.equals(id) || actor.equals(requester)) throw forbidden();
    lockOrdered(List.of(id, actor, requester));
    recent.requireMfa(id, true);
    superadmin(actor);
    var a = approvals.findById(id).orElseThrow(FactorRecoveryService::forbidden);
    var user = locked(id);
    var origin = locked(requester);
    if (!Objects.equals(a.getRequestId(), requestId)
        || !requester.equals(a.getRequesterId())
        || a.getConsumedAt() != null
        || !a.getExpiresAt().isAfter(Instant.now())
        || a.getTargetEpoch() != user.getSecurityEpoch()
        || !origin.isEnabled()
        || a.getRequesterEpoch() != origin.getSecurityEpoch()) throw forbidden();
    superadmin(requester);
    a.setConsumedAt(Instant.now());
    Replacement result;
    if (TotpService.METHOD.equals(user.getMfaMethod())) {
      if (!user.isEnabled() || !IdentityMailService.mailbox(user.getEmail())) throw forbidden();
      totps.deleteById(id);
      user.setMfaMethod("EMAIL_CODE");
      user.setRequireMfa(true);
      codes.deleteByUserId(id);
      resetFailures(user);
      revocation.revokeForFactorRecovery(id);
      mail.factorChanged(user);
      audit.record("TOTP_RESET", "USER", id, null, actor);
      result = new Replacement(null, false, true);
    } else if (a.getReplacementEmail() != null) {
      if (!user.isEnabled() || !EmailIdentityService.emailFactor(user)) throw forbidden();
      emails.recoverFactorEmailLocked(user, a.getReplacementEmail());
      codes.deleteByUserId(id);
      resetFailures(user);
      result = new Replacement(null, true, true);
    } else result = new Replacement(replace(user, actor), false, true);
    audit.record("FACTOR_RECOVERY_APPROVED", "USER", id, null, a.getRequestId());
    return result;
  }

  private CoordinateCardGenerateResponse replace(User user, String actor) {
    recoverable(user);
    var card = cards.generateOrRotate(user.getUserId(), false, actor);
    codes.deleteByUserId(user.getUserId());
    resetFailures(user);
    revocation.revokeForFactorRecovery(user.getUserId());
    mail.factorChanged(user);
    audit.record("FACTOR_REPLACED", "USER", user.getUserId(), null, actor);
    return new CoordinateCardGenerateResponse(
        card.userId(),
        card.version(),
        card.rows(),
        card.cols(),
        card.rowLabels(),
        card.colStart(),
        card.valueLength(),
        card.cells(),
        true,
        card.generatedAt());
  }

  private void recoverable(User user) {
    if (!user.isEnabled() || !cardMetadata.existsById(user.getUserId()))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Se requiere una tarjeta existente y cuenta habilitada");
  }

  private User locked(String id) {
    return users
        .findByUserIdForUpdate(id)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
  }

  private void lockOrdered(List<String> ids) {
    ids.stream().distinct().sorted().forEach(this::locked);
  }

  private void superadmin(String id) {
    if (!roles.existsByUserIdAndAppCodeAndRoleName(id, "GLOBAL", "superadmin")) throw forbidden();
  }

  private void enabled() {
    if (!settings.isEnabled())
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Recuperación de factores desactivada");
  }

  private static void resetFailures(User u) {
    u.setFactorRecoveryFailures(0);
    u.setFactorRecoveryLockedUntil(null);
  }

  private static ResponseStatusException forbidden() {
    return new ResponseStatusException(
        HttpStatus.FORBIDDEN, "Recuperación no autorizada o solicitud no vigente");
  }
}
