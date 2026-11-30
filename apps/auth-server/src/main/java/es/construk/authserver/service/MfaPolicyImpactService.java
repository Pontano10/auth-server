package es.construk.authserver.service;

import es.construk.authserver.bff.BffPortalAdminProperties;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.security.MfaFactor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.interceptor.TransactionAspectSupport;

/**
 * P2.25-B: before a stricter MFA policy is saved, find the accounts it would leave unable to
 * sign in with the methods they have set up today, in the changed scope and every client below it.
 *
 * <p>The change is applied inside the transaction and measured before and after, so the same code
 * that resolves a real sign-in decides; a preview always rolls back. Only accounts that could sign
 * in before and could not after count as affected. Saving with affected accounts needs the
 * administrator to accept that number (a preview older than the data asks again); leaving the
 * acting administrator, or every superadministrator, without a way into the portal is refused.
 *
 * <p>An account belongs to a client when it holds a role in its application, administers it or
 * has signed in to it; administrators also count against the administration portal.
 */
@Service
public class MfaPolicyImpactService {
  /** Accounts listed by name; the totals always cover all of them. */
  public static final int SAMPLE = 50;

  private final MfaScopePolicyService scopes;
  private final MfaPolicyService policies;
  private final UserRepository users;
  private final UserRoleRepository userRoles;
  private final AppAdminUserRepository appAdmins;
  private final UserAppStateRepository appStates;
  private final PairwiseSubjectService pairwiseSubjects;
  private final ObjectProvider<BffPortalAdminProperties> portal;
  private final AuditLogService audit;

  public MfaPolicyImpactService(
      MfaScopePolicyService scopes,
      MfaPolicyService policies,
      UserRepository users,
      UserRoleRepository userRoles,
      AppAdminUserRepository appAdmins,
      UserAppStateRepository appStates,
      PairwiseSubjectService pairwiseSubjects,
      ObjectProvider<BffPortalAdminProperties> portal,
      AuditLogService audit) {
    this.scopes = scopes;
    this.policies = policies;
    this.users = users;
    this.userRoles = userRoles;
    this.appAdmins = appAdmins;
    this.appStates = appStates;
    this.pairwiseSubjects = pairwiseSubjects;
    this.portal = portal;
    this.audit = audit;
  }

  /** One account the change would leave without a way in, with what would let it back. */
  public record AffectedAccount(
      String userId,
      String username,
      boolean you,
      boolean superadmin,
      List<String> clients,
      List<String> methods,
      int factors,
      boolean recoveryCode) {}

  /**
   * {@code affected}: accounts that can sign in now and could not after the change. {@code
   * alreadyBlocked}: accounts that already lack an accepted method in some client below (the
   * change does not cause it, but they are worth fixing). {@code accounts}: up to {@link #SAMPLE}
   * of the affected ones, yourself and superadministrators first. {@code fingerprint}: digest of
   * the exact set of affected accounts and clients (P2.28); saving with it refuses a change whose
   * set differs from the one the administrator reviewed, even with the same number.
   */
  public record Impact(
      int affected,
      int alreadyBlocked,
      boolean includesYou,
      boolean locksYouOut,
      boolean leavesNoSuperadmin,
      int checkedAccounts,
      List<AffectedAccount> accounts,
      String fingerprint) {
    /** Changes that are never saved, whatever the administrator accepts. */
    public boolean refused() {
      return locksYouOut || leavesNoSuperadmin;
    }
  }

  /** The change was not saved; the body says why and who would be affected. */
  public static class ImpactConflict extends org.springframework.web.server.ResponseStatusException {
    private final transient Impact impact;
    private final String code;

    ImpactConflict(String code, String message, Impact impact) {
      super(org.springframework.http.HttpStatus.CONFLICT, message);
      this.code = code;
      this.impact = impact;
    }

    public Impact impact() {
      return impact;
    }

    public String code() {
      return code;
    }
  }

  // ===== Previews (always rolled back) =====

  @Transactional
  public Impact previewScope(String scope, String code, MfaScopePolicyService.Setting in) {
    return preview(scope, code, () -> scopes.update(scope, code, in));
  }

  @Transactional
  public Impact previewClear(String scope, String code) {
    return preview(
        scope,
        code,
        () -> {
          scopes.clear(scope, code);
          return null;
        });
  }

  @Transactional
  public Impact previewRole(String role, MfaScopePolicyService.Setting in) {
    return preview("global", null, () -> scopes.updateRole(role, in));
  }

  private Impact preview(String scope, String code, Supplier<?> change) {
    try {
      return measure(scope, code, change);
    } finally {
      TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
    }
  }

  // ===== Changes, refused when they leave accounts without a way in =====

  @Transactional
  public MfaScopePolicyService.ScopeView updateScope(
      String scope, String code, MfaScopePolicyService.Setting in, Integer acceptAffected) {
    return updateScope(scope, code, in, acceptAffected, null);
  }

  @Transactional
  public MfaScopePolicyService.ScopeView updateScope(
      String scope,
      String code,
      MfaScopePolicyService.Setting in,
      Integer acceptAffected,
      String acceptFingerprint) {
    List<MfaScopePolicyService.ScopeView> out = new ArrayList<>(1);
    enforce(
        scope,
        code,
        () -> out.add(scopes.update(scope, code, in)),
        new Acceptance(acceptAffected, acceptFingerprint),
        keyOf(scope, code));
    return out.get(0);
  }

  @Transactional
  public void clearScope(String scope, String code, Integer acceptAffected) {
    clearScope(scope, code, acceptAffected, null);
  }

  @Transactional
  public void clearScope(
      String scope, String code, Integer acceptAffected, String acceptFingerprint) {
    enforce(
        scope,
        code,
        () -> {
          scopes.clear(scope, code);
          return null;
        },
        new Acceptance(acceptAffected, acceptFingerprint),
        keyOf(scope, code));
  }

  @Transactional
  public List<MfaScopePolicyService.RoleView> updateRole(
      String role, MfaScopePolicyService.Setting in, Integer acceptAffected) {
    return updateRole(role, in, acceptAffected, null);
  }

  @Transactional
  public List<MfaScopePolicyService.RoleView> updateRole(
      String role,
      MfaScopePolicyService.Setting in,
      Integer acceptAffected,
      String acceptFingerprint) {
    List<List<MfaScopePolicyService.RoleView>> out = new ArrayList<>(1);
    enforce(
        "global",
        null,
        () -> out.add(scopes.updateRole(role, in)),
        new Acceptance(acceptAffected, acceptFingerprint),
        "role:" + Objects.requireNonNullElse(role, ""));
    return out.get(0);
  }

  /**
   * Older endpoints that can still tighten MFA (the client's {@code requireMfa}/{@code mfaMethod},
   * «Exigir MFA» of the limits) run through the same measurement. They carry no acceptance: a
   * change that leaves accounts out is refused and belongs in the MFA view, which shows the list.
   */
  @Transactional
  public <T> T guarded(String scope, String code, Supplier<T> change) {
    List<T> out = new ArrayList<>(1);
    enforce(scope, code, () -> out.add(change.get()), new Acceptance(null, null), keyOf(scope, code));
    return out.get(0);
  }

  /**
   * A configuration import (P2.26) changes several scopes at once: it is measured as one change
   * over every interactive client and account. Runs inside the caller's transaction.
   */
  public Impact measureImport(Supplier<?> change) {
    return measure("global", null, change);
  }

  /** The import, refused like any other change when it leaves accounts without a way in. */
  public void enforceImport(Supplier<?> change, Integer acceptAffected) {
    enforceImport(change, acceptAffected, null);
  }

  public void enforceImport(Supplier<?> change, Integer acceptAffected, String acceptFingerprint) {
    enforce("global", null, change, new Acceptance(acceptAffected, acceptFingerprint), "config-import");
  }

  /** What the administrator accepted: at least this many accounts and, if given, exactly this set. */
  private record Acceptance(Integer count, String fingerprint) {}

  private void enforce(
      String scope, String code, Supplier<?> change, Acceptance accepted, String target) {
    Integer acceptAffected = accepted.count();
    Impact impact = measure(scope, code, change);
    if (impact.locksYouOut())
      throw new ImpactConflict(
          "mfa_policy_locks_you_out",
          "Con este cambio tu propia cuenta no podría entrar en el portal. Configura antes un"
              + " método aceptado.",
          impact);
    if (impact.leavesNoSuperadmin())
      throw new ImpactConflict(
          "mfa_policy_locks_out_superadmins",
          "Con este cambio ningún superadministrador podría entrar en el portal.",
          impact);
    if (impact.affected() > 0
        && (acceptAffected == null || acceptAffected < impact.affected()))
      throw new ImpactConflict(
          "mfa_policy_affects_accounts",
          impact.affected()
              + " cuentas no podrían entrar con los métodos que tienen. Revisa la lista en la"
              + " vista de MFA y confirma allí.",
          impact);
    // The same number is not enough when the reviewed list is known: someone may have removed a
    // factor or joined an application since the preview (P2.28).
    if (impact.affected() > 0
        && accepted.fingerprint() != null
        && !accepted.fingerprint().equals(impact.fingerprint()))
      throw new ImpactConflict(
          "mfa_policy_affected_changed",
          "Las cuentas afectadas han cambiado desde la vista previa. Revisa la lista nueva y"
              + " confirma otra vez.",
          impact);
    if (impact.affected() > 0)
      audit.record(
          "MFA_POLICY_ACCOUNTS_AFFECTED",
          "MFA_POLICY",
          target,
          null,
          "accounts=" + impact.affected() + " accepted=" + acceptAffected);
  }

  private static String keyOf(String scope, String code) {
    String s = Objects.requireNonNullElse(scope, "").strip().toLowerCase(java.util.Locale.ROOT);
    return "global".equals(s) ? "global" : s + ":" + code;
  }

  // ===== Measurement =====

  private record Pair(String userId, String clientId) {}

  private Impact measure(String scope, String code, Supplier<?> change) {
    String portalClient = portalClientId();
    // Which clients the change can reach, and who signs in to each of them.
    List<Client> reach = scopes.interactiveClients(scope, code);
    Map<String, List<Client>> byApp = new LinkedHashMap<>();
    Client portalEntry = null;
    for (Client c : reach) {
      if (c.getClientId().equals(portalClient)) portalEntry = c;
      if (c.getApp() != null)
        byApp.computeIfAbsent(c.getApp().getCode(), k -> new ArrayList<>()).add(c);
    }
    // The portal exists but this change cannot reach it (another application's scope).
    boolean portalOutOfReach =
        portalEntry == null
            && portalClient != null
            && !"global".equals(Objects.requireNonNullElse(scope, "").strip().toLowerCase(java.util.Locale.ROOT));
    Map<String, Account> accounts = new LinkedHashMap<>();
    for (User u : candidates(byApp.keySet(), portalEntry != null)) {
      if (!u.isEnabled()) continue;
      var account = account(u, byApp, portalEntry);
      if (account != null) accounts.put(u.getUserId(), account);
    }
    Set<Pair> before = blocked(accounts, reach);
    change.get();
    Set<Pair> after = blocked(accounts, reach);

    Map<String, List<String>> newly = new LinkedHashMap<>();
    for (Pair p : after)
      if (!before.contains(p))
        newly.computeIfAbsent(p.userId(), k -> new ArrayList<>()).add(p.clientId());
    Set<String> already = new LinkedHashSet<>();
    for (Pair p : before) already.add(p.userId());

    String actor = actorUserId();
    boolean includesYou = actor != null && newly.containsKey(actor);
    // Without a configured portal client, losing any client counts as being locked out; a
    // change that cannot reach the portal never locks its administrator out of it.
    boolean locksYouOut =
        includesYou
            && (portalEntry == null
                ? !portalOutOfReach
                : newly.get(actor).contains(portalEntry.getClientId()));
    boolean leavesNoSuperadmin = false;
    if (portalEntry != null) {
      final String pc = portalEntry.getClientId();
      var supers = accounts.values().stream().filter(a -> a.superadmin).toList();
      boolean anyBefore =
          supers.stream().anyMatch(a -> !before.contains(new Pair(a.user.getUserId(), pc)));
      boolean anyAfter =
          supers.stream().anyMatch(a -> !after.contains(new Pair(a.user.getUserId(), pc)));
      leavesNoSuperadmin = anyBefore && !anyAfter;
    }

    List<AffectedAccount> listed = new ArrayList<>();
    for (var e : newly.entrySet()) {
      Account a = accounts.get(e.getKey());
      // What would let the account back in, measured on the first client it loses.
      Client first =
          reach.stream().filter(c -> c.getClientId().equals(e.getValue().get(0))).findFirst().orElseThrow();
      var plan = plan(a, first);
      listed.add(
          new AffectedAccount(
              a.user.getUserId(),
              a.user.getUsername(),
              a.user.getUserId().equals(actor),
              a.superadmin,
              List.copyOf(e.getValue()),
              plan.allowed().stream().map(MfaFactor::name).toList(),
              plan.factors(),
              MfaPolicyService.recoveryAccepted(plan)));
    }
    listed.sort(
        Comparator.comparing((AffectedAccount x) -> !x.you())
            .thenComparing(x -> !x.superadmin())
            .thenComparing(AffectedAccount::username, Comparator.nullsLast(String::compareTo)));
    return new Impact(
        newly.size(),
        already.size(),
        includesYou,
        locksYouOut,
        leavesNoSuperadmin,
        accounts.size(),
        List.copyOf(listed.subList(0, Math.min(SAMPLE, listed.size()))),
        fingerprint(newly));
  }

  /** Digest of the exact affected set: account and the clients it loses, in a stable order. */
  static String fingerprint(Map<String, List<String>> newly) {
    if (newly.isEmpty()) return null;
    var lines = new java.util.TreeMap<String, String>();
    for (var e : newly.entrySet())
      lines.put(e.getKey(), String.join(",", new java.util.TreeSet<>(e.getValue())));
    StringBuilder text = new StringBuilder();
    lines.forEach((user, clients) -> text.append(user).append(':').append(clients).append('\n'));
    try {
      byte[] digest =
          java.security.MessageDigest.getInstance("SHA-256")
              .digest(text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
      return java.util.HexFormat.of().formatHex(digest, 0, 16);
    } catch (java.security.NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static final class Account {
    final User user;
    final boolean superadmin;
    final List<Client> clients;
    final List<MfaFactor> enrolled;

    Account(User user, boolean superadmin, List<Client> clients, List<MfaFactor> enrolled) {
      this.user = user;
      this.superadmin = superadmin;
      this.clients = clients;
      this.enrolled = enrolled;
    }
  }

  /**
   * Accounts worth measuring: everyone when the portal is in reach (its administrators hold
   * roles anywhere); otherwise only those with a role, administration or a sign-in in the
   * applications the change reaches.
   */
  private List<User> candidates(Set<String> appCodes, boolean portalInReach) {
    if (portalInReach) return users.findAll();
    Set<String> ids = new LinkedHashSet<>();
    for (String app : appCodes) {
      users.findByAppCode(app).forEach(u -> ids.add(u.getUserId()));
      appAdmins.findByAppCodeWithUser(app).forEach(a -> ids.add(a.getUser().getUserId()));
      ids.addAll(appStates.findUserIdsByAppCode(app));
    }
    return users.findAllById(ids);
  }

  private Account account(User u, Map<String, List<Client>> byApp, Client portalEntry) {
    String id = u.getUserId();
    Set<String> appCodes = new LinkedHashSet<>();
    boolean superadmin = false;
    boolean admin = false;
    for (var ur : userRoles.findByIdUserId(id)) {
      var role = ur.getRole();
      if (role == null || role.getApp() == null) continue;
      String app = role.getApp().getCode();
      appCodes.add(app);
      if ("GLOBAL".equals(app) && "superadmin".equals(role.getName())) superadmin = true;
      if ("GLOBAL".equals(app) && "admin".equals(role.getName())) admin = true;
    }
    var managed = appAdmins.findAppsManagedByUserId(id);
    managed.forEach(a -> appCodes.add(a.getCode()));
    appStates.findByUserIdWithAppCode(id).forEach(s -> appCodes.add(s.appCode()));
    Set<Client> mine = new LinkedHashSet<>();
    for (String app : appCodes) mine.addAll(byApp.getOrDefault(app, List.of()));
    if (portalEntry != null && (superadmin || admin || !managed.isEmpty())) mine.add(portalEntry);
    if (mine.isEmpty()) return null;
    return new Account(u, superadmin, List.copyOf(mine), policies.enrolled(u));
  }

  /** Pairs (account, client) whose sign-in could not be completed under the current state. */
  private Set<Pair> blocked(Map<String, Account> accounts, List<Client> reach) {
    Map<String, MfaScopePolicyService.Resolved> resolved = new HashMap<>();
    Map<String, Boolean> required = new HashMap<>();
    Set<Pair> out = new LinkedHashSet<>();
    for (Account a : accounts.values()) {
      var demand = scopes.forUserRoles(a.user.getUserId());
      for (Client c : a.clients) {
        var scope = resolved.computeIfAbsent(c.getClientId(), scopes::forClient);
        boolean clientRequired =
            required.computeIfAbsent(c.getClientId(), k -> policies.clientRequires(c));
        var plan = MfaPolicyService.compose(a.user, clientRequired, scope, demand, a.enrolled);
        if (!MfaPolicyService.satisfiable(plan)) out.add(new Pair(a.user.getUserId(), c.getClientId()));
      }
    }
    return out;
  }

  private MfaPolicyService.Plan plan(Account a, Client c) {
    return MfaPolicyService.compose(
        a.user,
        policies.clientRequires(c),
        scopes.forClient(c.getClientId()),
        scopes.forUserRoles(a.user.getUserId()),
        a.enrolled);
  }

  private String portalClientId() {
    var p = portal.getIfAvailable();
    return p == null ? null : p.getClientId();
  }

  /** The administrator making the change, as an internal account id; null when unknown. */
  private String actorUserId() {
    Authentication auth = SecurityContextHolder.getContext().getAuthentication();
    if (!(auth instanceof BearerTokenAuthentication bearer)) return null;
    if (!(bearer.getTokenAttributes().get("sub") instanceof String subject)
        || !(bearer.getTokenAttributes().get("client_id") instanceof String clientId)) return null;
    return pairwiseSubjects.internalUserId(clientId, subject);
  }
}
