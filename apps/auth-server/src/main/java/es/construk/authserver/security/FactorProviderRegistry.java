package es.construk.authserver.security;

import java.util.List;

/** Capabilities are distinct from evidence; prepared providers cannot satisfy a live login. */
public final class FactorProviderRegistry {
  public static final String EMAIL_AMR = "otp";
  public static final String CARD_AMR = "urn:construk:amr:coordinate_card";
  public static final String RECOVERY_AMR = "urn:construk:amr:recovery_code";
  public static final String TOTP_AMR = "urn:construk:amr:totp";
  public static final String WEBAUTHN_AMR = "urn:construk:amr:webauthn";

  public record Provider(
      String id,
      String amr,
      boolean interactive,
      boolean contingency,
      boolean phishingResistantProtocol,
      boolean userVerificationCapable) {}

  private static final List<Provider> PROVIDERS =
      List.of(
          new Provider("EMAIL_CODE", EMAIL_AMR, true, false, false, false),
          new Provider("COORDINATE_CARD", CARD_AMR, true, false, false, false),
          new Provider("TOTP", TOTP_AMR, true, false, false, false),
          new Provider("RECOVERY_CODE", RECOVERY_AMR, true, true, false, false),
          new Provider("WEBAUTHN", WEBAUTHN_AMR, true, false, true, true));

  private FactorProviderRegistry() {}

  public static List<Provider> providers() {
    return PROVIDERS;
  }

  /** Only methods emitted by currently integrated interactive providers qualify. */
  public static boolean currentMfaMethod(String amr) {
    return PROVIDERS.stream().anyMatch(p -> p.interactive() && p.amr().equals(amr));
  }
}
