package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Invitation;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.entity.UserRoleId;
import es.construk.authserver.jpa.repository.*;
import es.construk.authserver.security.PasswordHistoryService;
import es.construk.authserver.security.PasswordStrengthService;
import es.construk.authserver.service.mail.IdentityMailService;
import es.construk.authserver.service.mail.InvitationMail;
import es.construk.authserver.service.mail.MailNotifier;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Invitation signup: an administrator invites an email address, the person follows the link,
 * chooses a username and a password, and the account is created with the mailbox already proven
 * (they read the message) and, optionally, one role. Only the hash of the link secret is stored;
 * the secret travels in the URL fragment so it never reaches a server log or a Referer header.
 */
@Service
@RequiredArgsConstructor
public class InvitationService {
  public static final Duration TTL = Duration.ofDays(7);
  public static final int MAX_PENDING_PER_INVITER = 50;
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Pattern CREDENTIAL =
      Pattern.compile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{43}$");

  public record Summary(
      String id, String email, String appCode, String roleName, Instant createdAt, Instant expiresAt) {}

  private final PersonalDataService personalData;
  private final InvitationRepository invitations;
  private final UserRepository users;
  private final RoleRepository roles;
  private final AppRepository apps;
  private final ClientRepository clients;
  private final UserRoleRepository userRoles;
  private final AppManagementAccessService access;
  private final PasswordStrengthService strength;
  private final PasswordHistoryService history;
  private final PasswordEncoder encoder;
  private final AuditLogService audit;
  private final MailNotifier mailer;
  private final PrivilegedStepUp stepUp;
  private final TransactionTemplate tx;
  private final UserLifecycleEvents events;

  @Value("${oidc.issuer}")
  private String issuer;

  /** Creates the invitation and sends the message; if the message fails the invitation is revoked. */
  @Transactional(propagation = Propagation.NEVER)
  public Summary invite(String email, String appCode, String roleName) {
    return invite(email, appCode, roleName, null, null);
  }

  @Transactional(propagation = Propagation.NEVER)
  public Summary invite(String email, String appCode, String roleName, String username, String displayName) {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    String inviter = access.currentUserId(auth);
    if (inviter == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "No autenticado");
    String address = email == null ? "" : email.strip().toLowerCase(Locale.ROOT);
    if (address.length() > 254 || !IdentityMailService.mailbox(address)) throw bad("email");
    String app = blankToNull(appCode);
    String role = blankToNull(roleName);
    if ((app == null) != (role == null)) throw bad("role");
    if (app == null) {
      if (!access.isSuperadmin(auth))
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invitar sin rol requiere superadmin");
    } else {
      // Global roles (admin, superadmin) are never granted by invitation: they stay a deliberate,
      // separate step for a superadmin.
      if ("GLOBAL".equals(app)) throw bad("role");
    }
    String secret = randomSecret();
    Supplier<Invitation> create =
        () -> {
          if (role != null) {
            access.requireCanManageApp(app);
            boolean exists = roles.findByAppCode(app).stream().anyMatch(r -> r.getName().equals(role));
            if (!exists) throw bad("role");
          }
          Instant now = Instant.now();
          if (users.findFirstByEmailIgnoreCase(address).isPresent())
            throw new ResponseStatusException(HttpStatus.CONFLICT, "email_in_use");
          String loginName = optionalUsername(username);
          String fullName = personalName(displayName);
          if (invitations.findPendingBy(inviter, now).size() >= MAX_PENDING_PER_INVITER)
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "too_many_invitations");
          // A new invitation to the same address replaces the previous one (resend).
          for (var old : invitations.findPendingForEmail(address, now)) old.setRevokedAt(now);
          var invitation = new Invitation();
          invitation.setId(UUID.randomUUID().toString());
          invitation.setSecretHash(hash(secret));
          invitation.setEmail(address);
          invitation.setUsername(loginName);
          invitation.setDisplayName(fullName);
          invitation.setAppCode(app);
          invitation.setRoleName(role);
          invitation.setInvitedBy(inviter);
          invitation.setExpiresAt(now.plus(TTL));
          invitations.save(invitation);
          audit.record("INVITE_USER", "INVITATION", invitation.getId(), app, role);
          return invitation;
        };
    var created =
        role == null
            ? tx.execute(status -> create.get())
            : stepUp.execute("INVITATION_ROLE_GRANT", create);
    var message = message(inviter, created, secret);
    var result =
        mailer.send(created.getId(), address, message.subject(), message.html(), message.text());
    if (!result.success()) {
      tx.executeWithoutResult(
          status -> invitations.findById(created.getId()).ifPresent(i -> i.setRevokedAt(Instant.now())));
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "mail_not_sent");
    }
    return summary(created);
  }

  /**
   * P2.23: an app's machine client invites someone to its own app with one of its roles. Same
   * rules as a person's invitation (single use, 7 days, address not in use, pending cap per
   * inviter), with the client as inviter. The caller has already checked app and scope.
   */
  @Transactional(propagation = Propagation.NEVER)
  public Summary inviteAsClient(String clientId, String email, String appCode, String roleName) {
    return inviteAsClient(clientId, email, appCode, roleName, null, null);
  }

  @Transactional(propagation = Propagation.NEVER)
  public Summary inviteAsClient(String clientId, String email, String appCode, String roleName,
      String username, String displayName) {
    return inviteAsClient(clientId, email, appCode, roleName, username, displayName, false);
  }

  /**
   * P2.29: with {@code allowExisting} the answer is the same whether or not the address already has
   * an account, so the application cannot learn it. A person with an account gets a link that
   * adds the role to that account ({@link #join}); nothing is granted until they follow it.
   */
  @Transactional(propagation = Propagation.NEVER)
  public Summary inviteAsClient(String clientId, String email, String appCode, String roleName,
      String username, String displayName, boolean allowExisting) {
    String inviter = machineInviter(clientId);
    String address = email == null ? "" : email.strip().toLowerCase(Locale.ROOT);
    if (address.length() > 254 || !IdentityMailService.mailbox(address)) throw bad("email");
    String app = blankToNull(appCode);
    String role = blankToNull(roleName);
    if (app == null || role == null || "GLOBAL".equals(app)) throw bad("role");
    String secret = randomSecret();
    boolean[] existing = {false};
    var created =
        tx.execute(
            status -> {
              boolean exists = roles.findByAppCode(app).stream().anyMatch(r -> r.getName().equals(role));
              if (!exists) throw bad("role");
              Instant now = Instant.now();
              boolean hasAccount = users.findFirstByEmailIgnoreCase(address).isPresent();
              if (hasAccount && !allowExisting)
                throw new ResponseStatusException(HttpStatus.CONFLICT, "email_in_use");
              existing[0] = hasAccount;
              String loginName = optionalUsername(username);
              String fullName = personalName(displayName);
              if (invitations.findPendingBy(inviter, now).size() >= MAX_PENDING_PER_INVITER)
                throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "too_many_invitations");
              // A machine client only replaces its own application's pending invitation, never
              // one another application (or its administrators) sent to the same address.
              for (var old : invitations.findPendingForEmail(address, now))
                if (app.equals(old.getAppCode())) old.setRevokedAt(now);
              var invitation = new Invitation();
              invitation.setId(UUID.randomUUID().toString());
              invitation.setSecretHash(hash(secret));
              invitation.setEmail(address);
              invitation.setUsername(loginName);
              invitation.setDisplayName(fullName);
              invitation.setAppCode(app);
              invitation.setRoleName(role);
              invitation.setInvitedBy(inviter);
              invitation.setExpiresAt(now.plus(TTL));
              invitations.save(invitation);
              audit.record("INVITE_USER", "INVITATION", invitation.getId(), app, role);
              return invitation;
            });
    var message = message(inviter, created, secret, existing[0]);
    var result =
        mailer.send(created.getId(), address, message.subject(), message.html(), message.text());
    if (!result.success()) {
      tx.executeWithoutResult(
          status -> invitations.findById(created.getId()).ifPresent(i -> i.setRevokedAt(Instant.now())));
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "mail_not_sent");
    }
    return summary(created);
  }

  /** The inviter recorded for a machine client: fits the 64-character column. */
  static String machineInviter(String clientId) {
    String id = clientId == null ? "" : clientId;
    return "client:" + (id.length() > 57 ? id.substring(0, 57) : id);
  }

  @Transactional(readOnly = true)
  public List<Summary> pending() {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    Instant now = Instant.now();
    var rows =
        access.isSuperadmin(auth)
            ? invitations.findPending(now)
            : invitations.findPendingBy(access.currentUserId(auth), now);
    return rows.stream().map(InvitationService::summary).toList();
  }

  @Transactional
  public void revoke(String id) {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    var invitation =
        invitations
            .findByIdForUpdate(id)
            .filter(i -> i.pending(Instant.now()))
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "invitation_not_found"));
    if (!access.isSuperadmin(auth) && !invitation.getInvitedBy().equals(access.currentUserId(auth)))
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No autorizado");
    invitation.setRevokedAt(Instant.now());
    audit.record("REVOKE_INVITATION", "INVITATION", id, invitation.getAppCode(), null);
  }

  /** Pendientes de una aplicación, para su cliente de máquina (AR-6). */
  @Transactional(readOnly = true)
  public List<Summary> pendingForApp(String appCode) {
    return invitations.findPendingForApp(appCode, Instant.now()).stream()
        .map(InvitationService::summary)
        .toList();
  }

  /**
   * Un cliente de máquina anula una invitación pendiente de su aplicación, la enviase quien la
   * enviase (como al reinvitar el mismo correo). Si no es de la aplicación o ya no está pendiente,
   * {@code 404}, sin decir si existe en otra.
   */
  @Transactional
  public void revokeAsClient(String appCode, String id) {
    var invitation =
        invitations
            .findByIdForUpdate(id)
            .filter(i -> i.pending(Instant.now()))
            .filter(i -> appCode.equals(i.getAppCode()))
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "invitation_not_found"));
    invitation.setRevokedAt(Instant.now());
    audit.record("REVOKE_INVITATION", "INVITATION", id, appCode, null);
  }

  public enum Outcome {
    CREATED,
    INVALID,
    USERNAME,
    PASSWORD,
    PROFILE
  }

  /** Public: the link credential is the only proof. Wrong or used credentials all look the same. */
  @Transactional
  public Outcome accept(String credential, String username, String password, String confirmation) {
    return accept(credential, username, password, confirmation, null);
  }

  /**
   * {@code existing}: the address already has an account, so the page offers to add the access
   * to it instead of creating one. Only the holder of the link (the mailbox) ever sees it.
   */
  public record Details(String username, String displayName, boolean existing, String applicationUrl) {}

  /** Proof stays in a POST body; reading these defaults never consumes the invitation. */
  @Transactional(readOnly = true)
  public Details details(String credential) {
    if (credential == null || !CREDENTIAL.matcher(credential).matches()) throw bad("credential");
    var invitation = invitations.findById(credential.substring(0, 36)).orElse(null);
    if (invitation == null || !invitation.pending(Instant.now()) || !MessageDigest.isEqual(
        invitation.getSecretHash().getBytes(StandardCharsets.UTF_8),
        hash(credential.substring(37)).getBytes(StandardCharsets.UTF_8))) throw bad("credential");
    String applicationUrl = applicationHome(invitation.getAppCode());
    if (joinable(invitation) != null) return new Details(null, null, true, applicationUrl);
    return new Details(invitation.getUsername(), invitation.getDisplayName(), false, applicationUrl);
  }

  /** Offer a home page only when the app has a single HTTPS root among its logout returns. */
  private String applicationHome(String appCode) {
    if (appCode == null) return null;
    var homes = clients.findAppPostLogoutRedirectUris(appCode).stream()
        .map(InvitationService::httpsHome)
        .filter(Objects::nonNull)
        .distinct()
        .limit(2)
        .toList();
    return homes.size() == 1 ? homes.getFirst() : null;
  }

  private static String httpsHome(String value) {
    String origin = AccountActionService.webOrigin(value);
    if (origin == null || !origin.startsWith("https://")) return null;
    String path = URI.create(value).getRawPath();
    // Drop the logout query, such as ?salida, when returning after registration.
    return path.isEmpty() || "/".equals(path) ? origin + "/" : null;
  }

  /**
   * The account an invitation can add its role to: an invitation with a role whose address
   * belongs to an enabled account with that address verified. The link proves the mailbox, as it
   * does for a new account; an unverified address is never matched to an account by it.
   */
  private User joinable(Invitation invitation) {
    if (invitation.getAppCode() == null || invitation.getRoleName() == null) return null;
    return users
        .findFirstByEmailIgnoreCase(invitation.getEmail())
        .filter(u -> u.isEnabled() && u.isEmailVerified())
        .orElse(null);
  }

  /**
   * P2.29, public: the holder of the link adds the invited role to the account that already uses
   * that address. No session is created and nothing else of the account changes; the person signs
   * in as always (password, MFA) to use the role. Wrong, used or unusable links all look the same.
   */
  @Transactional
  public boolean join(String credential) {
    if (credential == null || !CREDENTIAL.matcher(credential).matches()) return false;
    var invitation = invitations.findByIdForUpdate(credential.substring(0, 36)).orElse(null);
    Instant now = Instant.now();
    if (invitation == null
        || !invitation.pending(now)
        || !MessageDigest.isEqual(
            invitation.getSecretHash().getBytes(StandardCharsets.UTF_8),
            hash(credential.substring(37)).getBytes(StandardCharsets.UTF_8))) return false;
    var user = joinable(invitation);
    if (user == null) return false;
    var role =
        roles.findByAppCodeAndName(invitation.getAppCode(), invitation.getRoleName()).orElse(null);
    if (role == null) return false;
    if (!userRoles.existsByUserIdAndAppCodeAndRoleName(
        user.getUserId(), invitation.getAppCode(), invitation.getRoleName())) {
      var link = new UserRole();
      link.setId(new UserRoleId(user.getUserId(), role.getId()));
      link.setUser(user);
      link.setRole(role);
      userRoles.save(link);
      audit.record("ADD_USER_ROLE", "USER", user.getUserId(), invitation.getAppCode(), invitation.getRoleName());
      events.publishRolesChanged(user.getUserId(), role.getApp());
    }
    invitation.setUsername(null);
    invitation.setDisplayName(null);
    invitation.setAcceptedAt(now);
    invitation.setAcceptedUserId(user.getUserId());
    audit.record("INVITATION_ACCEPTED", "USER", user.getUserId(), invitation.getAppCode(), null);
    return true;
  }

  private String optionalUsername(String value) {
    String name = blankToNull(value);
    if (name == null) return null;
    name = es.construk.authserver.security.UsernamePolicy.require(name);
    if (users.findByUsername(name).isPresent())
      throw new ResponseStatusException(HttpStatus.CONFLICT, "username_in_use");
    return name;
  }

  private static String personalName(String value) {
    String name = blankToNull(value);
    if (name != null && (name.length() > 100 || name.chars().anyMatch(Character::isISOControl)))
      throw bad("display_name");
    return name;
  }

  @Transactional
  public Outcome accept(String credential, String username, String password, String confirmation,
      String displayName) {
    if (credential == null || !CREDENTIAL.matcher(credential).matches()) return Outcome.INVALID;
    String id = credential.substring(0, 36);
    var invitation = invitations.findByIdForUpdate(id).orElse(null);
    Instant now = Instant.now();
    if (invitation == null
        || !invitation.pending(now)
        || !MessageDigest.isEqual(
            invitation.getSecretHash().getBytes(StandardCharsets.UTF_8),
            hash(credential.substring(37)).getBytes(StandardCharsets.UTF_8))) return Outcome.INVALID;
    String name = username == null ? "" : username.strip();
    if (!es.construk.authserver.security.UsernamePolicy.valid(name) || users.findByUsername(name).isPresent())
      return Outcome.USERNAME;
    if (users.findFirstByEmailIgnoreCase(invitation.getEmail()).isPresent()) return Outcome.INVALID;
    if (password == null || password.length() > 256 || !password.equals(confirmation))
      return Outcome.PASSWORD;
    try {
      strength.validateOrThrow(password);
    } catch (ResponseStatusException e) {
      return Outcome.PASSWORD;
    }
    String fullName;
    try {
      fullName = personalName(displayName == null ? invitation.getDisplayName() : displayName);
    } catch (ResponseStatusException invalid) {
      return Outcome.PROFILE;
    }
    var user = new User();
    user.setUsername(name);
    user.setEmail(invitation.getEmail());
    user.setEmailVerifiedAt(now);
    user.setVerifiedEmailVersion(user.getEmailVersion());
    user.setEnabled(true);
    String hash = encoder.encode(password);
    user.setPasswordHash(hash);
    user.setPasswordChangedAt(now);
    var saved = users.save(user);
    history.record(saved.getUserId(), hash);
    if (fullName != null) personalData.update(saved.getUserId(),
        new es.construk.authserver.data.request.PersonalDataRequest(fullName, null, null, null, null));
    if (invitation.getAppCode() != null) {
      var role =
          roles.findByAppCode(invitation.getAppCode()).stream()
              .filter(r -> r.getName().equals(invitation.getRoleName()))
              .findFirst();
      role.ifPresent(
          r -> {
            var link = new UserRole();
            link.setId(new UserRoleId(saved.getUserId(), r.getId()));
            link.setUser(saved);
            link.setRole(r);
            userRoles.save(link);
          });
    }
    invitation.setUsername(null);
    invitation.setDisplayName(null);
    invitation.setAcceptedAt(now);
    invitation.setAcceptedUserId(saved.getUserId());
    audit.record("INVITATION_ACCEPTED", "USER", saved.getUserId(), invitation.getAppCode(), null);
    return Outcome.CREATED;
  }

  private InvitationMail.Message message(String inviterId, Invitation i, String secret) {
    return message(inviterId, i, secret, false);
  }

  private InvitationMail.Message message(
      String inviterId, Invitation i, String secret, boolean hasAccount) {
    String by = users.findById(inviterId).map(User::getUsername).orElse("Un administrador");
    String link = issuer + "/invitation.html#" + i.getId() + "." + secret;
    var app = i.getAppCode() == null ? null : apps.findByCode(i.getAppCode()).orElse(null);
    return hasAccount
        ? InvitationMail.renderAccess(app, by, link, i.getExpiresAt())
        : InvitationMail.render(app, by, link, i.getExpiresAt());
  }

  private static Summary summary(Invitation i) {
    return new Summary(
        i.getId(), i.getEmail(), i.getAppCode(), i.getRoleName(), i.getCreatedAt(), i.getExpiresAt());
  }

  private static String randomSecret() {
    byte[] random = new byte[32];
    RANDOM.nextBytes(random);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
  }

  private static String hash(String secret) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value.strip();
  }

  private static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_" + field);
  }
}
