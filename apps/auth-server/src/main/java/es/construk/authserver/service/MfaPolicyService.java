package es.construk.authserver.service;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.exception.NotImplementedException;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.util.Locale;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@Transactional(readOnly = true)
public class MfaPolicyService {
  private final UserRepository userRepo;
  private final ClientRepository clientRepo;
  private final TotpService totp;
  private final es.construk.authserver.security.SecurityPolicyService policies;
  private final AdminEmailMfaService emailMfa;
  private final es.construk.authserver.jpa.repository.PasskeyCredentialRepository passkeys;

  @org.springframework.beans.factory.annotation.Autowired
  public MfaPolicyService(
      UserRepository userRepo,
      ClientRepository clientRepo,
      TotpService totp,
      es.construk.authserver.security.SecurityPolicyService policies,
      AdminEmailMfaService emailMfa,
      es.construk.authserver.jpa.repository.PasskeyCredentialRepository passkeys) {
    this.userRepo = userRepo;
    this.clientRepo = clientRepo;
    this.totp = totp;
    this.policies = policies;
    this.emailMfa = emailMfa;
    this.passkeys = passkeys;
  }

  /** Without the per-scope switch: the mailed code is always allowed (previous behaviour). */
  public MfaPolicyService(
      UserRepository userRepo,
      ClientRepository clientRepo,
      TotpService totp,
      es.construk.authserver.security.SecurityPolicyService policies) {
    this(userRepo, clientRepo, totp, policies, null, null);
  }

  /**
   * ASVS 6.3.6: the sign-in needs a second factor, the mailed code is not allowed for this client
   * and the person has no authenticator app or passkey. The page asks them to set one up.
   */
  public static class StrongFactorRequiredException extends ResponseStatusException {
    public StrongFactorRequiredException() {
      super(HttpStatus.CONFLICT, "Hace falta una app autenticadora o una llave de acceso");
    }
  }

  /** Whether the mailed code may be the second factor of a sign-in to this client. */
  public boolean emailFactorAllowed(String clientId) {
    return emailMfa == null || emailMfa.allowedFor(clientId);
  }

  /**
   * True when policy demands a second factor that only the mail could give here, so the sign-in
   * cannot go on until the person enrols an authenticator app or a passkey.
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
    var user = userRepo.getReferenceById(userId);
    var client = clientRepo.getReferenceById(clientId);
    return user.isRequireMfa() || client.isRequireMfa() || policyRequiresMfa(clientId);
  }

  /** MFA demanded by the client/app/global limits (client > app, floored by the global guardrail). */
  private boolean policyRequiresMfa(String clientId) {
    return policies.forClient(clientId).requireMfa();
  }

  /**
   * True when nothing specific is configured for this sign-in (neither the user nor the client names
   * a method), so any second factor, including the one an external provider vouched for, fits.
   */
  public boolean anyMethodAccepted(String userId, String clientId) {
    var user = userRepo.getReferenceById(userId);
    var client = clientRepo.getReferenceById(clientId);
    return unspecified(user.getMfaMethod()) && unspecified(client.getMfaMethod());
  }

  private static boolean unspecified(String method) {
    return method == null || method.isBlank() || "NONE".equalsIgnoreCase(method);
  }

  /** A risk step-up asks for a second factor even where policy does not. */
  public boolean isMfaRequired(String userId, String clientId, boolean riskStepUp) {
    return riskStepUp || isMfaRequired(userId, clientId);
  }

  /**
   * Whether a second factor asked for beyond policy (risk or `acr_values`) can be offered at all:
   * an enrolled TOTP, or else a mailbox for the code.
   */
  public boolean canStepUp(String userId) {
    return canStepUp(userId, null);
  }

  /** As {@link #canStepUp(String)}, without the mailbox where the client forbids the mailed code. */
  public boolean canStepUp(String userId, String clientId) {
    if (totp.status(userId).enabled()) return true;
    if (clientId != null && !emailFactorAllowed(clientId)) return false;
    String email = userRepo.getReferenceById(userId).getEmail();
    return email != null && !email.isBlank();
  }

  /** Policy decides when it requires MFA; a bare risk step-up uses TOTP if enrolled, else e-mail. */
  public MfaMethod methodFor(String userId, String clientId, boolean riskStepUp) {
    if (!riskStepUp || isMfaRequired(userId, clientId)) return preferredMethod(userId, clientId);
    if (totp.status(userId).enabled()) return MfaMethod.TOTP;
    // A risk step-up never blocks (P2.11): without an allowed factor it is skipped.
    return emailFactorAllowed(clientId) ? MfaMethod.EMAIL_CODE : MfaMethod.NONE;
  }

  /**
   * P2.18: when the client asked for the strong class ({@code urn:construk:acr:mfa}) and the person
   * has TOTP, a mailed code (or no factor) is replaced by TOTP; a mailed code can only reach {@code
   * mfa-email}. A method the user or client fixed (WebAuthn, card, TOTP) is never swapped: the
   * request's `acr_values` cannot downgrade a phishing-resistant factor. Without TOTP the usual
   * method applies and the `acr` tells the truth.
   */
  public MfaMethod methodFor(String userId, String clientId, boolean riskStepUp, boolean strongRequested) {
    if (!strongRequested || !hasStrongFactor(userId)) return methodFor(userId, clientId, riskStepUp);
    MfaMethod usual;
    try {
      usual = methodFor(userId, clientId, riskStepUp);
    } catch (StrongFactorRequiredException cannotHappenWithTotp) {
      return MfaMethod.TOTP;
    } catch (ResponseStatusException noMethodConfigured) {
      return MfaMethod.TOTP; // MFA required with nothing configured, and the person has TOTP.
    }
    return usual == MfaMethod.EMAIL_CODE || usual == MfaMethod.NONE ? MfaMethod.TOTP : usual;
  }

  /** Whether the person can prove the strong class with a factor this page asks for (TOTP). */
  public boolean hasStrongFactor(String userId) {
    return totp.status(userId).enabled();
  }

  public MfaMethod preferredMethod(String userId, String clientId) {
    MfaMethod method = configuredMethod(userId, clientId);
    if (method != MfaMethod.EMAIL_CODE || emailFactorAllowed(clientId)) return method;
    // ASVS 6.3.6: the mailed code is not a factor here; use a stronger one the person has.
    if (totp.status(userId).enabled()) return MfaMethod.TOTP;
    if (passkeys != null && !passkeys.findByUserIdAndRevokedAtIsNull(userId).isEmpty())
      return MfaMethod.WEBAUTHN;
    throw new StrongFactorRequiredException();
  }

  private MfaMethod configuredMethod(String userId, String clientId) {
    var user = userRepo.getReferenceById(userId);
    var client = clientRepo.getReferenceById(clientId);
    if (user.isRequireMfa() && "WEBAUTHN".equals(user.getMfaMethod())) return MfaMethod.WEBAUTHN;
    if (user.isRequireMfa() && "TOTP".equals(user.getMfaMethod())) return MfaMethod.TOTP;
    String method =
        client.getMfaMethod() != null
            ? client.getMfaMethod()
            : user.getMfaMethod() != null ? user.getMfaMethod() : null;
    if (method == null || "NONE".equalsIgnoreCase(method)) {
      if (policyRequiresMfa(clientId) && !user.isRequireMfa() && !client.isRequireMfa()) {
        // The application (not the user) demands MFA and nothing is configured: use the e-mail code.
        return MfaMethod.EMAIL_CODE;
      }
      if (user.isRequireMfa() || client.isRequireMfa()) {
        throw new ResponseStatusException(
            HttpStatus.CONFLICT, "MFA requerido sin método configurado");
      }
      return MfaMethod.NONE;
    }
    try {
      return MfaMethod.valueOf(method.toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException e) {
      throw new NotImplementedException("MFA no soportado: " + method);
    }
  }

  public String getEmail(String userId) {
    var user = userRepo.getReferenceById(userId);
    return user.getEmail();
  }
}
