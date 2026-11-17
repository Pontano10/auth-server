package es.construk.authserver.service;

import es.construk.authserver.data.internal.MfaMethod;
import es.construk.authserver.exception.NotImplementedException;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class MfaPolicyService {
  private final UserRepository userRepo;
  private final ClientRepository clientRepo;
  private final TotpService totp;
  private final es.construk.authserver.security.SecurityPolicyService policies;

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
    if (totp.status(userId).enabled()) return true;
    String email = userRepo.getReferenceById(userId).getEmail();
    return email != null && !email.isBlank();
  }

  /** Policy decides when it requires MFA; a bare risk step-up uses TOTP if enrolled, else e-mail. */
  public MfaMethod methodFor(String userId, String clientId, boolean riskStepUp) {
    if (!riskStepUp || isMfaRequired(userId, clientId)) return preferredMethod(userId, clientId);
    return totp.status(userId).enabled() ? MfaMethod.TOTP : MfaMethod.EMAIL_CODE;
  }

  public MfaMethod preferredMethod(String userId, String clientId) {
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
