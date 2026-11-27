package es.construk.authserver.security;

import es.construk.authserver.data.internal.MfaMethod;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Catalogue of second-factor methods with their assurance level. The level is this server's own
 * classification, read against OWASP ASVS 5.0 (V6) and NIST SP 800-63B; it claims no certification:
 *
 * <ul>
 *   <li>1 (bajo): the e-mail code (ASVS 6.3.6 forbids it at L3), SMS (6.6.1: never at L3) and the
 *       coordinate card, whose cells repeat (6.5.1 asks lookup secrets to be single-use).
 *   <li>2 (medio): an authenticator app (TOTP) and push approval; valid up to L2, not phishing
 *       resistant.
 *   <li>3 (alto): WebAuthn passkeys, either on the device (unlocked with biometrics or the screen
 *       lock) or on a physical FIDO2/U2F key: phishing resistant and user initiated (6.3.3 at L3).
 * </ul>
 *
 * <p>{@link #available} is false for methods that need an external provider not integrated yet;
 * they are listed so administrators see the whole map, but they never count as configured.
 */
public enum MfaFactor {
  EMAIL_CODE(1, true, MfaMethod.EMAIL_CODE, FactorProviderRegistry.EMAIL_AMR),
  SMS_CODE(1, false, null, null),
  COORDINATE_CARD(1, true, MfaMethod.COORDINATE_CARD, FactorProviderRegistry.CARD_AMR),
  TOTP(2, true, MfaMethod.TOTP, FactorProviderRegistry.TOTP_AMR),
  PUSH(2, false, null, null),
  WEBAUTHN_PLATFORM(3, true, MfaMethod.WEBAUTHN, FactorProviderRegistry.WEBAUTHN_AMR),
  WEBAUTHN_KEY(3, true, MfaMethod.WEBAUTHN, FactorProviderRegistry.WEBAUTHN_AMR);

  /** Lowest and highest assurance levels. */
  public static final int MIN_LEVEL = 1;

  public static final int MAX_LEVEL = 3;

  /** Most factors a sign-in may be asked for, one after the other, on top of the first one. */
  public static final int MAX_FACTORS = 3;

  /** Recovery codes stand in for one lost factor; single-use lookup secrets, level 2. */
  public static final int RECOVERY_LEVEL = 2;

  private final int level;
  private final boolean available;
  private final MfaMethod method;
  private final String amr;

  MfaFactor(int level, boolean available, MfaMethod method, String amr) {
    this.level = level;
    this.available = available;
    this.method = method;
    this.amr = amr;
  }

  public int level() {
    return level;
  }

  public boolean available() {
    return available;
  }

  /** The challenge the sign-in pages run for this factor; null while unavailable. */
  public MfaMethod method() {
    return method;
  }

  public String amr() {
    return amr;
  }

  public boolean webauthn() {
    return this == WEBAUTHN_PLATFORM || this == WEBAUTHN_KEY;
  }

  public static List<MfaFactor> availableFactors() {
    return Arrays.stream(values()).filter(MfaFactor::available).toList();
  }

  /** Parses a catalogue id; unknown values are rejected with an empty result. */
  public static java.util.Optional<MfaFactor> parse(String id) {
    if (id == null) return java.util.Optional.empty();
    try {
      return java.util.Optional.of(valueOf(id.strip().toUpperCase(Locale.ROOT)));
    } catch (IllegalArgumentException e) {
      return java.util.Optional.empty();
    }
  }

  /**
   * Factors a stored method name stands for ({@code WEBAUTHN} covers both kinds of passkey); used
   * for the legacy per-client and per-user method columns.
   */
  public static List<MfaFactor> ofMethod(String method) {
    if (method == null) return List.of();
    String m = method.strip().toUpperCase(Locale.ROOT);
    if ("WEBAUTHN".equals(m)) return List.of(WEBAUTHN_PLATFORM, WEBAUTHN_KEY);
    return parse(m).filter(MfaFactor::available).map(List::of).orElse(List.of());
  }

  /**
   * Kind of a stored passkey from the transports its authenticator reported at registration: only
   * USB, NFC or Bluetooth means a physical key; the device itself or a phone (hybrid) means the
   * platform authenticator. Unknown transports count as platform, so a "physical keys only" rule
   * never accepts a credential it cannot tell apart.
   */
  public static MfaFactor passkeyKind(String transportsJson) {
    String t = transportsJson == null ? "" : transportsJson.toLowerCase(Locale.ROOT);
    boolean roaming = t.contains("usb") || t.contains("nfc") || t.contains("ble");
    boolean platform = t.contains("internal") || t.contains("hybrid");
    return roaming && !platform ? WEBAUTHN_KEY : WEBAUTHN_PLATFORM;
  }
}
