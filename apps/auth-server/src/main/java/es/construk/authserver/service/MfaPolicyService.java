package es.construk.authserver.service;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.PasskeyCredentialRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.FactorProviderRegistry;
import es.construk.authserver.security.MfaFactor;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Decides, for one person signing in to one client, whether a second factor is needed, which
 * methods may give it, how strong they must be and how many are needed one after the other.
 *
 * <p>Sources, strictest wins: the scope policy (client &gt; application &gt; global, see {@link
 * MfaScopePolicyService}), the roles the account holds and the person's own choice (turning MFA
 * on with an authenticator app or a passkey raises their own floor to that method's level). An
 * external identity provider never counts: its second factor is not ours (FEDERACION.md).
 */
@Service
@Transactional(readOnly = true)
public class MfaPolicyService {
  private final UserRepository userRepo;
  private final ClientRepository clientRepo;
  private final TotpService totp;
  private final es.construk.authserver.security.SecurityPolicyService policies;
  private final AdminEmailMfaService emailMfa;
  private final PasskeyCredentialRepository passkeys;
  private final MfaScopePolicyService scopes;
  private final CoordinateCardService cards;

  @org.springframework.beans.factory.annotation.Autowired
  public MfaPolicyService(
      UserRepository userRepo,
      ClientRepository clientRepo,
      TotpService totp,
      es.construk.authserver.security.SecurityPolicyService policies,
      AdminEmailMfaService emailMfa,
      PasskeyCredentialRepository passkeys,
      MfaScopePolicyService scopes,
      CoordinateCardService cards) {
    this.userRepo = userRepo;
    this.clientRepo = clientRepo;
    this.totp = totp;
    this.policies = policies;
    this.emailMfa = emailMfa;
    this.passkeys = passkeys;
    this.scopes = scopes;
    this.cards = cards;
  }

  /** Without scope policy, cards or passkeys (unit tests): every available method is allowed. */
  public MfaPolicyService(
      UserRepository userRepo,
      ClientRepository clientRepo,
      TotpService totp,
      es.construk.authserver.security.SecurityPolicyService policies,
      AdminEmailMfaService emailMfa,
      PasskeyCredentialRepository passkeys) {
    this(userRepo, clientRepo, totp, policies, emailMfa, passkeys, null, null);
  }

  public MfaPolicyService(
      UserRepository userRepo,
      ClientRepository clientRepo,
      TotpService totp,
      es.construk.authserver.security.SecurityPolicyService policies) {
    this(userRepo, clientRepo, totp, policies, null, null, null, null);
  }

  /**
   * The sign-in needs a second factor and none of the methods the policy accepts is set up on
   * this account. The page explains it and points to the account page.
   */
  public static class StrongFactorRequiredException extends ResponseStatusException {
    public StrongFactorRequiredException() {
      super(HttpStatus.CONFLICT, "Hace falta configurar un método de verificación aceptado");
    }
  }

  /**
   * What this sign-in asks for. {@code usable} are the allowed methods this account has set up,
   * best first (the person's own method, then the highest level).
   */
  public record Plan(
      boolean required,
      int minLevel,
      int factors,
      List<MfaFactor> allowed,
      List<MfaFactor> usable,
      List<String> roles,
      List<MfaFactor> extraAllowed,
      List<MfaFactor> extraUsable) {
    /** Without a personal floor the extra factors follow the same list. */
    public Plan(
        boolean required,
        int minLevel,
        int factors,
        List<MfaFactor> allowed,
        List<MfaFactor> usable,
        List<String> roles) {
      this(required, minLevel, factors, allowed, usable, roles, allowed, usable);
    }

    /** Whether this method may be the first (or only) factor. */
    public boolean allows(MfaFactor f) {
      return allowed.contains(f);
    }

    /**
     * Whether this method may be one of the further factors of a cumulative sign-in: the scope's
     * list, without the person's own floor (one factor at that floor is already proven).
     */
    public boolean allowsExtra(MfaFactor f) {
      return extraAllowed.contains(f);
    }

    /** Distinct challenges among the usable methods (both kinds of passkey are one). */
    public int usableChallenges() {
      return (int) usable.stream().map(MfaFactor::method).distinct().count();
    }
  }

  public Plan plan(String userId, String clientId) {
    User user = userRepo.getReferenceById(userId);
    var client = clientRepo.getReferenceById(clientId);
    boolean required = user.isRequireMfa() || client.isRequireMfa() || policyRequiresMfa(clientId);
    if (scopes != null)
      return compose(
          user, required, scopes.forClient(clientId), scopes.forUserRoles(userId), enrolled(user));
    return compose(
        user, required, MfaFactor.MIN_LEVEL, 1, legacyAllowed(client.getMfaMethod(), clientId),
        List.of(), enrolled(user));
  }

  /**
   * The same plan from values already loaded, so an administrator can measure a whole policy
   * change (P2.25-B) without one query per account and client for what does not change.
   */
  public static Plan compose(
      User user,
      boolean clientRequired,
      MfaScopePolicyService.Resolved scope,
      MfaScopePolicyService.RoleDemand demand,
      List<MfaFactor> enrolled) {
    // The person's own «exigir MFA» counts exactly as in a real sign-in.
    boolean required =
        user.isRequireMfa() || clientRequired || scope.requireMfa() || demand.requireMfa();
    int minLevel = Math.max(scope.minLevel(), demand.minLevel());
    int factors = Math.max(scope.factors(), demand.factors());
    final int floor = minLevel;
    List<MfaFactor> allowed =
        scope.methods().entrySet().stream()
            .filter(e -> Boolean.TRUE.equals(e.getValue()))
            .map(e -> MfaFactor.valueOf(e.getKey()))
            .filter(f -> f.available() && f.level() >= floor)
            .sorted()
            .toList();
    return compose(user, required, minLevel, factors, allowed, demand.roles(), enrolled);
  }

  private static Plan compose(
      User user,
      boolean required,
      int minLevel,
      int factors,
      List<MfaFactor> allowed,
      List<String> roles,
      List<MfaFactor> enrolled) {
    // The person's own choice only raises the level of the first factor: nothing weaker than
    // their method, and never a method the scope switched off. If the scope takes nothing that
    // strong, the scope's own list applies.
    List<MfaFactor> own = personal(user);
    final List<MfaFactor> scopeAllowed = allowed;
    if (!own.isEmpty()) {
      int personal = own.get(0).level();
      var raised = allowed.stream().filter(f -> f.level() >= personal).toList();
      if (!raised.isEmpty()) allowed = raised;
    }
    if (factors > 1 || minLevel > MfaFactor.MIN_LEVEL) required = true;
    // The method the person picked for themselves is suggested first, whatever its level.
    List<MfaFactor> picked =
        user.isRequireMfa() ? MfaFactor.ofMethod(user.getMfaMethod()) : List.of();
    final List<MfaFactor> accepted = allowed;
    List<MfaFactor> usable =
        enrolled.stream()
            .filter(accepted::contains)
            .sorted(preference(picked))
            .toList();
    var extraAllowed = new ArrayList<>(scopeAllowed);
    accepted.stream().filter(f -> !extraAllowed.contains(f)).forEach(extraAllowed::add);
    List<MfaFactor> extraUsable =
        enrolled.stream().filter(extraAllowed::contains).sorted(preference(picked)).toList();
    return new Plan(
        required, minLevel, factors, accepted, usable, roles, List.copyOf(extraAllowed), extraUsable);
  }

  /**
   * Whether a password sign-in under this plan can be completed with the methods the account has
   * set up today: one accepted for the first step and, in all, as many distinct methods as factors.
   * Recovery codes are left out: they stand in for a lost factor, they do not make one.
   */
  public static boolean satisfiable(Plan plan) {
    if (!plan.required()) return true;
    if (plan.usable().isEmpty()) return false;
    return plan.extraUsable().stream().map(MfaFactor::method).distinct().count() >= plan.factors();
  }

  /** «Exigir MFA» set by the old per-client switch or the limits of the client and its app. */
  public boolean clientRequires(es.construk.authserver.jpa.entity.Client client) {
    return client.isRequireMfa() || policyRequiresMfa(client.getClientId());
  }

  private List<MfaFactor> legacyAllowed(String clientMethod, String clientId) {
    var fixed = MfaFactor.ofMethod(clientMethod);
    if (!fixed.isEmpty()) return fixed;
    List<MfaFactor> out = new ArrayList<>();
    for (MfaFactor f : MfaFactor.availableFactors())
      if (f != MfaFactor.EMAIL_CODE || emailFactorAllowed(clientId)) out.add(f);
    return out;
  }

  /** The method the person turned on for themselves (authenticator app or passkey). */
  private static List<MfaFactor> personal(User user) {
    if (!user.isRequireMfa()) return List.of();
    var own = MfaFactor.ofMethod(user.getMfaMethod());
    return own.isEmpty() || own.get(0).level() <= MfaFactor.MIN_LEVEL ? List.of() : own;
  }

  private static Comparator<MfaFactor> preference(List<MfaFactor> own) {
    return Comparator.<MfaFactor>comparingInt(f -> own.contains(f) ? 0 : 1)
        .thenComparing(Comparator.comparingInt(MfaFactor::level).reversed())
        .thenComparing(Comparator.naturalOrder());
  }

  /** Methods this account can answer right now. */
  public List<MfaFactor> enrolled(String userId) {
    return enrolled(userRepo.getReferenceById(userId));
  }

  /** Methods this account can answer right now. */
  public List<MfaFactor> enrolled(User user) {
    String userId = user.getUserId();
    List<MfaFactor> out = new ArrayList<>();
    if (user.getEmail() != null && !user.getEmail().isBlank()) out.add(MfaFactor.EMAIL_CODE);
    boolean card =
        cards != null
            ? cards.hasActiveCard(userId)
            : "COORDINATE_CARD".equalsIgnoreCase(String.valueOf(user.getMfaMethod()));
    if (card) out.add(MfaFactor.COORDINATE_CARD);
    if (totpEnabled(userId)) out.add(MfaFactor.TOTP);
    if (passkeys != null) {
      for (var c : passkeys.findByUserIdAndRevokedAtIsNull(userId)) {
        var kind = MfaFactor.passkeyKind(c.getTransports());
        if (!out.contains(kind)) out.add(kind);
      }
    } else if ("WEBAUTHN".equalsIgnoreCase(String.valueOf(user.getMfaMethod()))) {
      out.add(MfaFactor.WEBAUTHN_PLATFORM);
      out.add(MfaFactor.WEBAUTHN_KEY);
    }
    return out;
  }

  /** Whether the mailed code may be the second factor of a sign-in to this client. */
  public boolean emailFactorAllowed(String clientId) {
    if (scopes != null)
      return Boolean.TRUE.equals(scopes.forClient(clientId).methods().get(MfaFactor.EMAIL_CODE.name()));
    return emailMfa == null || emailMfa.allowedFor(clientId);
  }

  /**
   * True when policy demands a second factor and none of the accepted methods is set up yet, so
   * the sign-in cannot go on until the person enrols one.
   */
  public boolean strongFactorMissing(String userId, String clientId, boolean riskStepUp, boolean strong) {
    try {
      methodFor(userId, clientId, riskStepUp, strong);
      return false;
    } catch (StrongFactorRequiredException ex) {
      return true;
    }
  }

  public boolean isMfaRequired(String userId, String clientId) {
    return plan(userId, clientId).required();
  }

  /** MFA demanded by the client/app/global limits (client > app, floored by the global guardrail). */
  private boolean policyRequiresMfa(String clientId) {
    return policies.forClient(clientId).requireMfa();
  }

  /** A risk step-up asks for a second factor even where policy does not. */
  public boolean isMfaRequired(String userId, String clientId, boolean riskStepUp) {
    return riskStepUp || isMfaRequired(userId, clientId);
  }

  /** Whether a factor asked for beyond policy can be offered at all, ignoring client rules. */
  public boolean canStepUp(String userId) {
    var user = userRepo.getReferenceById(userId);
    return !enrolled(user).isEmpty();
  }

  /** As {@link #canStepUp(String)}, with the methods this client accepts. */
  public boolean canStepUp(String userId, String clientId) {
    return canStepUp(userId, clientId, false);
  }

  public boolean canStepUp(String userId, String clientId, boolean emailPrimary) {
    if (clientId == null)
      return enrolled(userId).stream().anyMatch(f -> !emailPrimary || f != MfaFactor.EMAIL_CODE);
    return !pending(plan(userId, clientId), List.of(), emailPrimary).isEmpty();
  }

  /** A mailed sign-in must leave enough distinct, enrolled non-mail factors for the policy. */
  public boolean emailSignInAllowed(String userId, String clientId) {
    var plan = plan(userId, clientId);
    return !plan.required() || (!pending(plan, List.of(), true).isEmpty()
        && plan.extraUsable().stream().filter(f -> f != MfaFactor.EMAIL_CODE)
            .map(MfaFactor::method).distinct().count() >= plan.factors());
  }

  /** Policy decides when it requires MFA; a bare risk step-up uses the best accepted method. */
  public MfaMethod methodFor(String userId, String clientId, boolean riskStepUp) {
    return methodFor(userId, clientId, riskStepUp, false, null, List.of());
  }

  public MfaMethod methodFor(
      String userId, String clientId, boolean riskStepUp, boolean strongRequested) {
    return methodFor(userId, clientId, riskStepUp, strongRequested, null, List.of());
  }

  /**
   * The challenge for the next factor of this sign-in. {@code choice} is the method the person
   * picked on the page (ignored unless accepted and set up); {@code done} are the {@code amr} of
   * the factors already proven in this sign-in, never asked again. P2.18: when the client asks
   * for the strong class ({@code urn:construk:acr:mfa}), the mailed code is passed over if the
   * person has anything stronger. A risk step-up never blocks (P2.11): without an accepted factor
   * it is skipped.
   */
  public MfaMethod methodFor(
      String userId,
      String clientId,
      boolean riskStepUp,
      boolean strongRequested,
      String choice,
      Collection<String> done) {
    return methodFor(userId, clientId, riskStepUp, strongRequested, choice, done, false);
  }

  public MfaMethod methodFor(
      String userId, String clientId, boolean riskStepUp, boolean strongRequested,
      String choice, Collection<String> done, boolean emailPrimary) {
    var plan = plan(userId, clientId);
    if (!plan.required() && !riskStepUp) return MfaMethod.NONE;
    var pending = pending(plan, done, emailPrimary);
    if (strongRequested && pending.stream().anyMatch(f -> f != MfaFactor.EMAIL_CODE))
      pending = pending.stream().filter(f -> f != MfaFactor.EMAIL_CODE).toList();
    if (pending.isEmpty()) {
      if (plan.required()) throw new StrongFactorRequiredException();
      return MfaMethod.NONE;
    }
    var chosen = MfaFactor.parse(choice).filter(pending::contains);
    return chosen.orElse(pending.get(0)).method();
  }

  /** Accepted, set-up methods not yet proven in this sign-in. */
  public List<MfaFactor> pending(Plan plan, Collection<String> done) {
    return pending(plan, done, false);
  }

  /** Primary e-mail is unavailable here; it never meets the floor of a second factor. */
  public List<MfaFactor> pending(Plan plan, Collection<String> done, boolean emailPrimary) {
    Set<String> proven = done == null ? Set.of() : Set.copyOf(done);
    // Once a factor the first step accepts is proven, the further ones may be any the scope takes.
    boolean floorMet = plan.allowed().stream().anyMatch(f -> proven.contains(f.amr()));
    var candidates = floorMet ? plan.extraUsable() : plan.usable();
    return candidates.stream()
        .filter(f -> !proven.contains(f.amr()))
        .filter(f -> !emailPrimary || f != MfaFactor.EMAIL_CODE).toList();
  }

  /** Whether the person can prove the strong class with a factor this page asks for. */
  public boolean hasStrongFactor(String userId) {
    return totpEnabled(userId);
  }

  private boolean totpEnabled(String userId) {
    var status = totp.status(userId);
    return status != null && status.enabled();
  }

  /** The challenge a sign-in to this client starts with (no choice made, nothing proven yet). */
  public MfaMethod preferredMethod(String userId, String clientId) {
    var plan = plan(userId, clientId);
    if (plan.usable().isEmpty()) {
      if (plan.required()) throw new StrongFactorRequiredException();
      return MfaMethod.NONE;
    }
    return plan.usable().get(0).method();
  }

  /** Whether a passkey with these transports may be the factor of a sign-in to this client. */
  public boolean acceptsPasskey(String userId, String clientId, String transports) {
    return plan(userId, clientId).allows(MfaFactor.passkeyKind(transports));
  }

  /** Whether this client accepts any kind of passkey (set up or not: recovery replaces them). */
  public boolean passkeyAccepted(String userId, String clientId) {
    var plan = plan(userId, clientId);
    return plan.allowed().stream().anyMatch(MfaFactor::webauthn)
        || plan.extraAllowed().stream().anyMatch(MfaFactor::webauthn);
  }

  /**
   * Whether a recovery code may stand in for the factor this sign-in asks for now: only for a
   * single-factor policy of level 2 or lower that accepts a method other than a passkey (a
   * passkey has its own recovery, FACTOR_RECOVERY.md MFA-02). It never adds a factor the person
   * never had to a cumulative sign-in.
   */
  public static boolean recoveryAccepted(Plan plan) {
    return plan.factors() <= 1
        && plan.minLevel() <= MfaFactor.RECOVERY_LEVEL
        && plan.allowed().stream()
            .anyMatch(f -> !f.webauthn() && f.level() <= MfaFactor.RECOVERY_LEVEL);
  }

  /** Whether any kind of passkey is accepted and set up for this sign-in. */
  public boolean passkeyUsable(String userId, String clientId) {
    return plan(userId, clientId).usable().stream().anyMatch(MfaFactor::webauthn);
  }

  /**
   * How many of the factors proven in this sign-in the plan accepts: distinct methods, each once.
   * Both kinds of passkey share one {@code amr}; {@code passkeyKind} is the kind of the passkey
   * behind its retained proof (null when unknown), needed only when the plan accepts just one kind.
   * A recovery code stands in for one factor when the plan accepts level 2.
   */
  public static int satisfied(
      Plan plan, Collection<String> secondFactors, MfaFactor passkeyKind, boolean recoveryCurrent) {
    int count = 0;
    boolean floor = false;
    boolean recovery = false;
    for (String amr : new LinkedHashSet<>(secondFactors)) {
      if (FactorProviderRegistry.RECOVERY_AMR.equals(amr)) {
        recovery = recoveryCurrent && recoveryAccepted(plan);
        continue;
      }
      if (FactorProviderRegistry.WEBAUTHN_AMR.equals(amr)) {
        if (passkeyAccepted(plan.extraAllowed(), passkeyKind)) {
          count++;
          floor |= passkeyAccepted(plan.allowed(), passkeyKind);
        }
        continue;
      }
      for (MfaFactor f : MfaFactor.values()) {
        if (f.available() && !f.webauthn() && amr.equals(f.amr()) && plan.allowsExtra(f)) {
          count++;
          floor |= plan.allows(f);
          break;
        }
      }
    }
    if (recovery) {
      count++;
      floor = true;
    }
    // At least one of them must meet the first step's list (the person's own floor).
    return floor ? count : 0;
  }

  private static boolean passkeyAccepted(List<MfaFactor> accepted, MfaFactor kind) {
    boolean both =
        accepted.contains(MfaFactor.WEBAUTHN_PLATFORM) && accepted.contains(MfaFactor.WEBAUTHN_KEY);
    return both || (kind != null && accepted.contains(kind));
  }

  public String getEmail(String userId) {
    var user = userRepo.getReferenceById(userId);
    return user.getEmail();
  }
}
