package es.construk.authserver.service;

import java.util.Collection;
import java.util.List;

/**
 * Authentication context classes (`acr`) this server asserts. They describe the factors actually
 * completed in the sign-in and are derived from its `amr` evidence; they are this server's own
 * names and claim no external assurance level.
 */
public final class AcrLevels {
  /** One factor: a password, a mailed code or an external provider. */
  public static final String SINGLE = "urn:construk:acr:single";

  /** A first factor plus a code mailed to the user (or a recovery code standing in for it). */
  public static final String MFA_EMAIL = "urn:construk:acr:mfa-email";

  /** A first factor plus TOTP, a passkey or a coordinate card. */
  public static final String MFA = "urn:construk:acr:mfa";

  public static final List<String> SUPPORTED = List.of(SINGLE, MFA_EMAIL, MFA);

  /** Longest `acr_values` accepted; anything longer is a malformed request. */
  public static final int MAX_REQUEST_LENGTH = 255;

  private static final List<String> STRONG =
      List.of(
          es.construk.authserver.security.FactorProviderRegistry.TOTP_AMR,
          es.construk.authserver.security.FactorProviderRegistry.WEBAUTHN_AMR,
          es.construk.authserver.security.FactorProviderRegistry.CARD_AMR);

  private AcrLevels() {}

  /** 1 single factor, 2 with a mailed code, 3 with a stronger second factor; 0 without evidence. */
  public static int level(Collection<String> methods) {
    if (methods == null || methods.isEmpty()) return 0;
    // `mfa` is only ever added by a local second factor or a user-verified passkey sign-in.
    if (!methods.contains("mfa")) return 1;
    return methods.stream().anyMatch(STRONG::contains) ? 3 : 2;
  }

  public static String of(Collection<String> methods) {
    return switch (level(methods)) {
      case 0 -> null;
      case 1 -> SINGLE;
      case 2 -> MFA_EMAIL;
      default -> MFA;
    };
  }

  /**
   * Lowest level among the requested values this server knows; 0 when none is known. `acr_values`
   * is a voluntary request (OpenID Connect Core 1.0, 3.1.2.1): unknown values are ignored.
   */
  public static int requested(String acrValues) {
    if (acrValues == null || acrValues.isBlank()) return 0;
    int lowest = 0;
    for (String value : acrValues.trim().split("\\s+")) {
      int index = SUPPORTED.indexOf(value);
      if (index >= 0 && (lowest == 0 || index + 1 < lowest)) lowest = index + 1;
    }
    return lowest;
  }
}
