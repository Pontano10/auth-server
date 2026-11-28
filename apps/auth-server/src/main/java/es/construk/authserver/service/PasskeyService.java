package es.construk.authserver.service;

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import es.construk.authserver.config.PasskeyProperties;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.security.MfaFactor;
import es.construk.authserver.security.webauthn.*;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.web.AuthenticationEvidence;
import java.security.SecureRandom;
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
public class PasskeyService {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final ObjectConverter CONVERTER = new ObjectConverter();
  private final UserRepository users;
  private final PasskeyCredentialRepository credentials;
  private final PasskeyChallengeRepository challenges;
  private final OpSessionManager sessions;
  private final PasskeyProperties settings;
  private final MfaPolicyService mfaPolicy;
  private final AuthorizationRevocationService revocation;
  private final AuditLogService audit;
  private final FactorRecoveryService recovery;
  private final IdentityMailService mail;

  public record Context(
      String userId,
      String opId,
      String browserId,
      String transactionId,
      String clientId,
      AuthenticationEvidence evidence,
      boolean limitedRecovery) {
    public Context(
        String userId,
        String opId,
        String browserId,
        String transactionId,
        String clientId,
        AuthenticationEvidence evidence) {
      this(userId, opId, browserId, transactionId, clientId, evidence, false);
    }
  }

  public record Options(String ceremonyId, Instant expiresAt, Map<String, Object> publicKey) {
    public Options {
      publicKey = Map.copyOf(publicKey);
    }

    @Override
    public Map<String, Object> publicKey() {
      return Map.copyOf(publicKey);
    }
  }

  public record Entry(
      String id,
      String label,
      Instant createdAt,
      Instant lastUsedAt,
      boolean backupEligible,
      boolean backupState,
      String kind) {
    public Entry(
        String id,
        String label,
        Instant createdAt,
        Instant lastUsedAt,
        boolean backupEligible,
        boolean backupState) {
      this(id, label, createdAt, lastUsedAt, backupEligible, backupState, null);
    }
  }

  public List<Entry> list(Context ctx) {
    var u = actor(ctx);
    if (ctx.limitedRecovery()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    return active(u).stream()
        .map(
            c ->
                new Entry(
                    c.getId(),
                    c.getLabel(),
                    c.getCreatedAt(),
                    c.getLastUsedAt(),
                    c.isBackupEligible(),
                    c.isBackupState(),
                    es.construk.authserver.security.MfaFactor.passkeyKind(c.getTransports()).name()))
        .toList();
  }

  public Options beginRegistration(Context ctx, String label, boolean enforce) {
    var u = actor(ctx);
    management(ctx, u);
    if (label == null
        || label.isBlank()
        || label.length() > 64
        || label.chars().anyMatch(Character::isISOControl))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nombre de passkey inválido");
    var existing = active(u);
    if (!ctx.limitedRecovery() && existing.size() >= settings.getMaxCredentials())
      throw new ResponseStatusException(HttpStatus.CONFLICT, "Límite de passkeys alcanzado");
    var c = begin(ctx, u, "REGISTER");
    c.setLabel(label.strip());
    c.setEnforce(!ctx.limitedRecovery() && enforce);
    if (u.getPasskeyHandle() == null) u.setPasskeyHandle(random());
    String handle = handle(u);
    Map<String, Object> options = new LinkedHashMap<>();
    options.put("challenge", c.getChallenge());
    options.put("rp", Map.of("id", settings.getRpId(), "name", settings.getName()));
    options.put(
        "user", Map.of("id", handle, "name", u.getUsername(), "displayName", u.getUsername()));
    options.put(
        "pubKeyCredParams",
        List.of(
            Map.of("type", "public-key", "alg", -7), Map.of("type", "public-key", "alg", -257)));
    options.put("excludeCredentials", descriptors(existing));
    options.put(
        "authenticatorSelection",
        Map.of("residentKey", "preferred", "userVerification", "required"));
    options.put("attestation", "none");
    options.put("timeout", settings.getChallengeLifetimeSeconds() * 1000);
    challenges.save(c);
    return new Options(c.getId(), c.getExpiresAt(), Map.copyOf(options));
  }

  public boolean finishRegistration(Context ctx, String ceremonyId, String json) {
    var u = actor(ctx);
    management(ctx, u);
    var c = ceremony(ctx, u, ceremonyId, "REGISTER");
    if (c == null) return false;
    PasskeyCredential stored;
    try {
      var data =
          new WebAuthnVerifier(settings.policy())
              .verifyRegistration(
                  json,
                  decode(c.getChallenge()),
                  ctx.limitedRecovery()
                      ? WebAuthnPolicy.Purpose.RECOVERY_ENROLLMENT
                      : WebAuthnPolicy.Purpose.REGISTRATION);
      var attestation = data.getAttestationObject();
      if (attestation == null) return failed(c);
      var a = attestation.getAuthenticatorData();
      var attested = a.getAttestedCredentialData();
      if (attested == null) return failed(c);
      String id = encode(attested.getCredentialId());
      byte[] encoded = CONVERTER.getCborMapper().writeValueAsBytes(attested);
      if (id.length() > 1366
          || encoded.length > 4096
          || credentials.findByCredentialHash(credentialHash(id)).isPresent()
          || (!ctx.limitedRecovery() && active(u).size() >= settings.getMaxCredentials()))
        return failed(c);
      stored = new PasskeyCredential();
      stored.setUserId(u.getUserId());
      stored.setRpId(settings.getRpId());
      stored.setCredentialHash(credentialHash(id));
      stored.setCredentialId(id);
      stored.setUserHandle(handle(u));
      stored.setPublicKeyData(encoded);
      stored.setSignCount(a.getSignCount());
      stored.setUvInitialized(a.isFlagUV());
      stored.setBackupEligible(a.isFlagBE());
      stored.setBackupState(a.isFlagBS());
      stored.setLabel(c.getLabel());
      String transports =
          CONVERTER
              .getJsonMapper()
              .writeValueAsString(data.getTransports() == null ? Set.of() : data.getTransports());
      if (transports.length() <= 256) stored.setTransports(transports);
    } catch (IllegalArgumentException | tools.jackson.core.JacksonException e) {
      return failed(c);
    }
    credentials.saveAndFlush(stored);
    if (ctx.limitedRecovery()) {
      for (var previous : active(u)) {
        if (!previous.getId().equals(stored.getId())) {
          previous.setRevokedAt(Instant.now());
          previous.setRevocationReason("PASSKEY_RECOVERY");
        }
      }
      recovery.invalidateForPasskeyChange(u.getUserId());
      audit.record("PASSKEY_RECOVERED", "USER", u.getUserId(), null, stored.getId());
    }
    c.setConsumedAt(Instant.now());
    if (c.isEnforce()) {
      if (!"WEBAUTHN".equals(u.getMfaMethod())) recovery.invalidateForPasskeyChange(u.getUserId());
      u.setRequireMfa(true);
      u.setMfaMethod("WEBAUTHN");
    }
    audit.record("PASSKEY_REGISTERED", "USER", u.getUserId(), null, stored.getId());
    revocation.revokeForUser(u.getUserId());
    mail.factorChanged(u);
    return true;
  }

  public Options beginAuthentication(Context ctx) {
    var u = actor(ctx);
    if (ctx.limitedRecovery()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    if (ctx.clientId() != null && !mfaPolicy.passkeyUsable(u.getUserId(), ctx.clientId()))
      throw rejected();
    // Offer only the kinds of passkey this client accepts (device or physical key).
    var existing =
        active(u).stream()
            .filter(
                c ->
                    ctx.clientId() == null
                        || mfaPolicy.acceptsPasskey(u.getUserId(), ctx.clientId(), c.getTransports()))
            .toList();
    if (existing.isEmpty())
      throw new ResponseStatusException(HttpStatus.CONFLICT, "No hay passkeys inscritas");
    var c = begin(ctx, u, "AUTHENTICATE");
    challenges.save(c);
    return new Options(
        c.getId(),
        c.getExpiresAt(),
        Map.of(
            "challenge",
            c.getChallenge(),
            "rpId",
            settings.getRpId(),
            "allowCredentials",
            descriptors(existing),
            "userVerification",
            (ctx.clientId() == null || settings.isLoginRequiresUv()) ? "required" : "preferred",
            "timeout",
            settings.getChallengeLifetimeSeconds() * 1000));
  }

  public FactorProof finishAuthentication(Context ctx, String ceremonyId, String json) {
    var u = actor(ctx);
    if (ctx.limitedRecovery()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    var c = ceremony(ctx, u, ceremonyId, "AUTHENTICATE");
    if (c == null) return null;
    if (ctx.clientId() != null && !mfaPolicy.passkeyUsable(u.getUserId(), ctx.clientId()))
      return null;
    PasskeyCredential stored;
    CredentialRecordImpl snapshot;
    boolean uv;
    try {
      if (json == null || json.length() > 65536) return rejectProof(c);
      var tree = CONVERTER.getJsonMapper().readTree(json);
      String rawId = tree.path("rawId").asString();
      if (rawId == null || rawId.length() > 1366) return rejectProof(c);
      stored = credentials.findByCredentialHash(credentialHash(rawId)).orElse(null);
      if (stored == null
          || !u.getUserId().equals(stored.getUserId())
          || stored.getRevokedAt() != null
          || !settings.getRpId().equals(stored.getRpId())
          || (ctx.clientId() != null
              && !mfaPolicy.acceptsPasskey(u.getUserId(), ctx.clientId(), stored.getTransports())))
        return rejectProof(c);
      var attested =
          CONVERTER
              .getCborMapper()
              .readValue(stored.getPublicKeyData(), AttestedCredentialData.class);
      if (attested == null) return rejectProof(c);
      snapshot =
          new CredentialRecordImpl(
              new NoneAttestationStatement(),
              stored.isUvInitialized(),
              stored.isBackupEligible(),
              stored.isBackupState(),
              stored.getSignCount(),
              attested,
              null,
              null,
              null,
              Set.of());
      var verified =
          new WebAuthnVerifier(settings.policy())
              .verifyAuthentication(
                  json,
                  decode(c.getChallenge()),
                  snapshot,
                  new WebAuthnVerifier.CredentialBinding(
                      u.getUserId(), stored.getUserId(), stored.getUserHandle()),
                  ctx.clientId() == null
                      ? WebAuthnPolicy.Purpose.PRIVILEGED_ACTION
                      : WebAuthnPolicy.Purpose.AUTHENTICATION);
      var authenticator = verified.getAuthenticatorData();
      if (authenticator == null) return rejectProof(c);
      uv = authenticator.isFlagUV();
    } catch (IllegalArgumentException | tools.jackson.core.JacksonException e) {
      return rejectProof(c);
    }
    stored.setSignCount(snapshot.getCounter());
    stored.setUvInitialized(Boolean.TRUE.equals(snapshot.isUvInitialized()));
    stored.setBackupState(Boolean.TRUE.equals(snapshot.isBackedUp()));
    stored.setLastUsedAt(Instant.now());
    c.setConsumedAt(Instant.now());
    audit.record("PASSKEY_AUTHENTICATED", "USER", u.getUserId(), null, stored.getId());
    return new FactorProof(
        FactorProviderRegistry.WEBAUTHN_AMR,
        Instant.now(),
        stored.getId(),
        uv,
        settings.fingerprint(),
        ctx.transactionId());
  }

  /** Challenge of a sign-in without password; it lives only in the browser session and is single-use. */
  public record LoginChallenge(String challenge, Instant expiresAt)
      implements java.io.Serializable {}

  public record LoginResult(String userId, String username, FactorProof proof) {}

  private static final String LOGIN_CHALLENGE = PasskeyService.class.getName() + ".login";

  public boolean passwordless() {
    return settings.isEnabled() && settings.isPasswordless();
  }

  public Map<String, Object> beginLogin(jakarta.servlet.http.HttpSession session) {
    if (!passwordless()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    var expires = Instant.now().plusSeconds(settings.getChallengeLifetimeSeconds());
    String challenge = random();
    session.setAttribute(LOGIN_CHALLENGE, new LoginChallenge(challenge, expires));
    return Map.of(
        "challenge",
        challenge,
        "rpId",
        settings.getRpId(),
        "allowCredentials",
        List.of(),
        "userVerification",
        "required",
        "timeout",
        settings.getChallengeLifetimeSeconds() * 1000);
  }

  /**
   * Verifies a discoverable-credential assertion as the only login factor. A user-verified passkey
   * is possession plus inherence or knowledge, so it also stands in for the second factor.
   */
  public LoginResult finishLogin(
      jakarta.servlet.http.HttpSession session, String json, String transactionId) {
    if (!passwordless()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    var pending = session.getAttribute(LOGIN_CHALLENGE);
    session.removeAttribute(LOGIN_CHALLENGE);
    if (!(pending instanceof LoginChallenge c)
        || !c.expiresAt().isAfter(Instant.now())
        || json == null
        || json.length() > 65536) return null;
    try {
      var tree = CONVERTER.getJsonMapper().readTree(json);
      String rawId = tree.path("rawId").asString();
      if (rawId.isEmpty() || rawId.length() > 1366) return null;
      var stored = credentials.findByCredentialHash(credentialHash(rawId)).orElse(null);
      // The lookup hash already binds the relying party, so only revocation can disqualify it.
      if (stored == null || stored.getRevokedAt() != null) return null;
      var u =
          users
              .findByUserIdForUpdate(stored.getUserId())
              .filter(User::isEnabled)
              .orElse(null);
      if (u == null) return null;
      var attested =
          CONVERTER
              .getCborMapper()
              .readValue(stored.getPublicKeyData(), AttestedCredentialData.class);
      if (attested == null) return null;
      var snapshot =
          new CredentialRecordImpl(
              new NoneAttestationStatement(),
              stored.isUvInitialized(),
              stored.isBackupEligible(),
              stored.isBackupState(),
              stored.getSignCount(),
              attested,
              null,
              null,
              null,
              Set.of());
      var verified =
          new WebAuthnVerifier(settings.policy())
              .verifyAuthentication(
                  json,
                  decode(c.challenge()),
                  snapshot,
                  new WebAuthnVerifier.CredentialBinding(
                      u.getUserId(), stored.getUserId(), stored.getUserHandle()),
                  WebAuthnPolicy.Purpose.PRIVILEGED_ACTION);
      var authenticator = verified.getAuthenticatorData();
      if (authenticator == null || !authenticator.isFlagUV()) return null;
      stored.setSignCount(snapshot.getCounter());
      stored.setUvInitialized(Boolean.TRUE.equals(snapshot.isUvInitialized()));
      stored.setBackupState(Boolean.TRUE.equals(snapshot.isBackedUp()));
      stored.setLastUsedAt(Instant.now());
      audit.record("PASSKEY_LOGIN", "USER", u.getUserId(), null, stored.getId());
      return new LoginResult(
          u.getUserId(),
          u.getUsername(),
          new FactorProof(
              FactorProviderRegistry.WEBAUTHN_AMR,
              Instant.now(),
              stored.getId(),
              true,
              settings.fingerprint(),
              transactionId));
    } catch (IllegalArgumentException | tools.jackson.core.JacksonException e) {
      return null;
    }
  }

  public void remove(Context ctx, String id) {
    var u = actor(ctx);
    if (ctx.limitedRecovery()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    management(ctx, u);
    var c =
        credentials
            .findById(id)
            .filter(p -> p.getUserId().equals(u.getUserId()) && p.getRevokedAt() == null)
            .orElseThrow(PasskeyService::rejected);
    if ("WEBAUTHN".equals(u.getMfaMethod()) && active(u).size() <= 1)
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Añade otra passkey antes de retirar la última");
    c.setRevokedAt(Instant.now());
    c.setRevocationReason("USER_REMOVED");
    revocation.revokeForUser(u.getUserId());
    audit.record("PASSKEY_REMOVED", "USER", u.getUserId(), null, id);
    mail.factorChanged(u);
  }

  public boolean beginRecovery(Context ctx, String code) {
    var u = actor(ctx);
    if (ctx.clientId() == null
        || ctx.limitedRecovery()
        || !RecentIdentityAuthentication.recent(ctx.evidence().authenticatedAt(), Instant.now())
        || !mfaPolicy.passkeyAccepted(u.getUserId(), ctx.clientId()))
      throw rejected();
    return recovery.consume(u.getUserId(), code);
  }

  /** A passkey sign-in already stands for password plus second factor while its proof is fresh. */
  public boolean signInSatisfies(String userId, AuthenticationEvidence evidence, String transaction) {
    if (evidence == null || !evidence.passkeySignIn() || !passwordless()) return false;
    var p = evidence.factorProofs().get(FactorProviderRegistry.WEBAUTHN_AMR);
    var now = Instant.now();
    boolean current = transaction != null && transaction.equals(p.getTransactionId());
    if (!FactorProviderRegistry.WEBAUTHN_AMR.equals(p.getMethod())
        || p.getVerifiedAt().isAfter(now)
        || (!current && settings.getSsoLifetimeSeconds() == 0)
        || p.getVerifiedAt()
            .isBefore(now.minusSeconds(current ? 300 : settings.getSsoLifetimeSeconds()))
        || !settings.fingerprint().equals(p.getPolicy())) return false;
    var u = users.findById(userId).orElse(null);
    if (u == null || !u.isEnabled() || u.getSecurityEpoch() != evidence.securityEpoch())
      return false;
    return active(u).stream().anyMatch(c -> c.getId().equals(p.getCredentialId()));
  }

  /**
   * Whether the passkey behind a passkey sign-in is of a kind this client accepts as its factor
   * (a client may take only security keys, or no passkey at all).
   */
  public boolean signInAccepted(String userId, String clientId, AuthenticationEvidence evidence) {
    if (evidence == null) return false;
    var proof = evidence.factorProofs().get(FactorProviderRegistry.WEBAUTHN_AMR);
    if (proof == null) return false;
    var u = users.findById(userId).orElse(null);
    if (u == null) return false;
    String credential = proof.getCredentialId();
    return active(u).stream()
        .filter(c -> c.getId().equals(credential))
        .anyMatch(c -> mfaPolicy.acceptsPasskey(userId, clientId, c.getTransports()));
  }

  public boolean reusable(String userId, String clientId, AuthenticationEvidence evidence) {
    return satisfies(userId, clientId, evidence, null);
  }

  /**
   * Whether the factors proven in this sign-in cover what the client asks for now: as many
   * distinct accepted methods as the policy demands (cumulative MFA), each one fresh (this
   * transaction, or the single sign-on lifetime) and, for a passkey, still registered and of an
   * accepted kind. A policy that changed since (other methods, higher level) asks again.
   */
  public boolean satisfies(
      String userId, String clientId, AuthenticationEvidence evidence, String transaction) {
    var proven = provenFactors(userId, evidence, transaction);
    if (proven.methods().isEmpty()) return false;
    var plan = mfaPolicy.plan(userId, clientId);
    return MfaPolicyService.satisfied(plan, proven.methods(), proven.kind(), proven.recoveryCurrent())
        >= plan.factors();
  }

  /** Valid proofs usable by this client's next challenge, including older session payloads. */
  public List<String> completedFactors(
      String userId, String clientId, AuthenticationEvidence evidence, String transaction) {
    var proven = provenFactors(userId, evidence, transaction);
    if (proven.methods().isEmpty()) return List.of();
    var plan = mfaPolicy.plan(userId, clientId);
    // An unaccepted kind must be offered again, even though both kinds share one AMR.
    boolean floor = MfaPolicyService.satisfied(plan, proven.methods(), proven.kind(),
        proven.recoveryCurrent()) > 0;
    return proven.methods().stream().filter(method -> {
      if (FactorProviderRegistry.WEBAUTHN_AMR.equals(method))
        return proven.kind() != null && plan.allowsExtra(proven.kind())
            && (floor || plan.allows(proven.kind()));
      return Arrays.stream(MfaFactor.values())
          .anyMatch(f -> f.available() && !f.webauthn() && method.equals(f.amr())
              && plan.allowsExtra(f));
    }).toList();
  }

  private record ProvenFactors(List<String> methods,
      MfaFactor kind, boolean recoveryCurrent) {
    private static final ProvenFactors EMPTY = new ProvenFactors(List.of(), null, false);
  }

  private ProvenFactors provenFactors(
      String userId, AuthenticationEvidence evidence, String transaction) {
    if (evidence == null || evidence.authenticatedAt() == null || evidence.factorProof() == null)
      return ProvenFactors.EMPTY;
    var u = users.findById(userId).orElse(null);
    if (u == null || !u.isEnabled() || u.getSecurityEpoch() != evidence.securityEpoch())
      return ProvenFactors.EMPTY;
    var p = evidence.factorProof();
    boolean current = transaction != null && transaction.equals(p.getTransactionId());
    var now = Instant.now();
    if (!evidence.hasPrimaryFactor() || !evidence.methods().contains("mfa")
        || !currentProof(evidence, p, transaction, now)) return ProvenFactors.EMPTY;
    MfaFactor kind = null;
    var proven = new ArrayList<String>();
    for (var entry : evidence.factorProofs().entrySet()) {
      var proof = entry.getValue();
      if (!entry.getKey().equals(proof.getMethod())
          || !currentProof(evidence, proof, transaction, now)) continue;
      if (FactorProviderRegistry.WEBAUTHN_AMR.equals(proof.getMethod())) {
        if (!settings.isEnabled()
            || (settings.isLoginRequiresUv() && !Boolean.TRUE.equals(proof.getUv()))) continue;
        var credential = credentials
            .findById(proof.getCredentialId() == null ? "" : proof.getCredentialId())
            .filter(c -> c.getRevokedAt() == null && userId.equals(c.getUserId())
                && settings.getRpId().equals(c.getRpId()));
        if (credential.isEmpty()) continue;
        kind = MfaFactor.passkeyKind(credential.get().getTransports());
      }
      proven.add(proof.getMethod());
    }
    boolean recoveryCurrent = current && FactorProviderRegistry.RECOVERY_AMR.equals(p.getMethod());
    return new ProvenFactors(List.copyOf(proven), kind, recoveryCurrent);
  }

  private boolean currentProof(
      AuthenticationEvidence evidence, FactorProof proof, String transaction, Instant now) {
    boolean current = transaction != null && transaction.equals(proof.getTransactionId());
    return proof.getMethod() != null
        && evidence.secondFactors().contains(proof.getMethod())
        && proof.getVerifiedAt() != null
        && !proof.getVerifiedAt().isAfter(now)
        && !proof.getVerifiedAt().isBefore(evidence.authenticatedAt())
        && (current || settings.getSsoLifetimeSeconds() != 0)
        && !proof.getVerifiedAt().isBefore(
            now.minusSeconds(current ? 300 : settings.getSsoLifetimeSeconds()))
        && Objects.equals(policy(proof.getMethod()), proof.getPolicy());
  }

  public FactorProof legacyProof(
      String userId, String clientId, String method, String transaction) {
    return new FactorProof(
        method,
        Instant.now(),
        null,
        false,
        policy(method),
        transaction);
  }

  /** What a proof was checked against: the passkey settings, or simply the method itself. */
  private String policy(String method) {
    return FactorProviderRegistry.WEBAUTHN_AMR.equals(method) || "WEBAUTHN".equals(method)
        ? settings.fingerprint()
        : method;
  }

  private static String amr(String method) {
    return switch (method) {
      case "EMAIL_CODE" -> FactorProviderRegistry.EMAIL_AMR;
      case "COORDINATE_CARD" -> FactorProviderRegistry.CARD_AMR;
      case "TOTP" -> FactorProviderRegistry.TOTP_AMR;
      case "WEBAUTHN" -> FactorProviderRegistry.WEBAUTHN_AMR;
      default -> "unsupported";
    };
  }

  private User actor(Context ctx) {
    if (ctx == null
        || ctx.userId() == null
        || ctx.opId() == null
        || ctx.browserId() == null
        || ctx.transactionId() == null) throw rejected();
    if (!settings.isEnabled()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    var u =
        users
            .findByUserIdForUpdate(ctx.userId())
            .filter(User::isEnabled)
            .orElseThrow(PasskeyService::rejected);
    var e = ctx.evidence();
    if (e == null
        || e.authenticatedAt() == null
        || e.authenticatedAt().isAfter(Instant.now())
        || e.securityEpoch() != u.getSecurityEpoch()
        || (ctx.clientId() != null && !ctx.limitedRecovery()
            ? !e.hasPrimaryFactor() : !e.methods().contains("pwd"))) throw rejected();
    sessions.requireActive(ctx.opId(), ctx.userId());
    return u;
  }

  private void management(Context ctx, User u) {
    var e = ctx.evidence();
    var now = Instant.now();
    if (!RecentIdentityAuthentication.recent(e.authenticatedAt(), now))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Reautenticación reciente requerida");
    if (ctx.limitedRecovery()) {
      if (ctx.clientId() == null || !mfaPolicy.passkeyAccepted(u.getUserId(), ctx.clientId()))
        throw rejected();
      return;
    }
    boolean existing =
        u.isRequireMfa()
            || u.isEmailFactorEnrolled()
            || (u.getMfaMethod() != null && !"NONE".equals(u.getMfaMethod()))
            || !active(u).isEmpty();
    if (existing) {
      var p = e.factorProof();
      if (p == null
          || p.getVerifiedAt() == null
          || p.getVerifiedAt().isBefore(now.minusSeconds(300))
          || p.getVerifiedAt().isAfter(now)
          || !e.methods().contains("mfa")
          || !FactorProviderRegistry.currentMfaMethod(p.getMethod())
          || FactorProviderRegistry.RECOVERY_AMR.equals(p.getMethod()))
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "MFA reciente requerido");
      if ("WEBAUTHN".equals(u.getMfaMethod())
          && (!FactorProviderRegistry.WEBAUTHN_AMR.equals(p.getMethod())
              || !Boolean.TRUE.equals(p.getUv())
              || !settings.fingerprint().equals(p.getPolicy())
              || credentials
                  .findById(p.getCredentialId() == null ? "" : p.getCredentialId())
                  .filter(c -> u.getUserId().equals(c.getUserId()) && c.getRevokedAt() == null)
                  .isEmpty())) throw rejected();
    }
  }

  private PasskeyChallenge begin(Context ctx, User u, String purpose) {
    var now = Instant.now();
    if (u.getPasskeyRequestedAt() != null
        && u.getPasskeyRequestedAt().plusSeconds(settings.getMinimumIntervalSeconds()).isAfter(now))
      throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
    u.setPasskeyRequestedAt(now);
    challenges.deleteByUserIdAndExpiresAtBefore(u.getUserId(), now.minusSeconds(86400));
    challenges.invalidate(u.getUserId(), ctx.opId(), tx(ctx), purpose, now);
    var c = new PasskeyChallenge();
    c.setId(UUID.randomUUID().toString());
    c.setUserId(u.getUserId());
    c.setOpSessionId(ctx.opId());
    c.setBrowserHash(PasskeyHashes.hash(ctx.browserId()));
    c.setTransactionId(tx(ctx));
    c.setPurpose(purpose);
    c.setRecovery(ctx.limitedRecovery());
    c.setChallenge(random());
    c.setSecurityEpoch(u.getSecurityEpoch());
    c.setPrimaryMillis(ctx.evidence().authenticatedAt().toEpochMilli());
    c.setPolicy(settings.fingerprint());
    c.setExpiresAt(now.plusSeconds(settings.getChallengeLifetimeSeconds()));
    return c;
  }

  private PasskeyChallenge ceremony(Context ctx, User u, String id, String purpose) {
    if (id == null || !id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) return null;
    var c = challenges.findById(id).orElse(null);
    if (c == null
        || !u.getUserId().equals(c.getUserId())
        || c.isRecovery() != ctx.limitedRecovery()
        || c.getConsumedAt() != null
        || c.getAttempts() >= 5
        || !c.getExpiresAt().isAfter(Instant.now())
        || c.getSecurityEpoch() != u.getSecurityEpoch()
        || !ctx.opId().equals(c.getOpSessionId())
        || !PasskeyHashes.hash(ctx.browserId()).equals(c.getBrowserHash())
        || !tx(ctx).equals(c.getTransactionId())
        || !purpose.equals(c.getPurpose())
        || c.getPrimaryMillis() != ctx.evidence().authenticatedAt().toEpochMilli()
        || !settings.fingerprint().equals(c.getPolicy())) return null;
    return c;
  }

  private static String tx(Context ctx) {
    return ctx.transactionId();
  }

  private static boolean failed(PasskeyChallenge c) {
    c.setAttempts(c.getAttempts() + 1);
    if (c.getAttempts() >= 5) c.setConsumedAt(Instant.now());
    return false;
  }

  private static FactorProof rejectProof(PasskeyChallenge c) {
    failed(c);
    return null;
  }

  private static List<Map<String, String>> descriptors(List<PasskeyCredential> values) {
    return values.stream()
        .map(c -> Map.of("type", "public-key", "id", c.getCredentialId()))
        .toList();
  }

  private List<PasskeyCredential> active(User u) {
    return credentials.findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
        u.getUserId(), settings.getRpId());
  }

  private String credentialHash(String id) {
    return PasskeyHashes.hash(settings.getRpId() + "|" + id);
  }

  private String handle(User u) {
    return encode(
        java.util.HexFormat.of()
            .parseHex(PasskeyHashes.hash(settings.getRpId() + "|" + u.getPasskeyHandle())));
  }

  private static String random() {
    byte[] b = new byte[32];
    RANDOM.nextBytes(b);
    return encode(b);
  }

  private static String encode(byte[] v) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(v);
  }

  private static byte[] decode(String v) {
    return Base64.getUrlDecoder().decode(v);
  }

  private static ResponseStatusException rejected() {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Ceremonia de passkey no válida");
  }
}
