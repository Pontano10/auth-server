package es.construk.authserver.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** High-entropy OAuth credentials are indexed by a versioned digest, never stored in clear text. */
public final class TokenDigests {
  private TokenDigests() {}

  public static String digest(String value) {
    if (!isToken(value)) return "invalid";
    try {
      return "sha256:"
          + HexFormat.of()
              .formatHex(
                  MessageDigest.getInstance("SHA-256")
                      .digest(value.getBytes(StandardCharsets.US_ASCII)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  public static boolean isCredential(String value) {
    return value != null && value.matches("[A-Za-z0-9_-]{43,128}");
  }

  public static boolean isToken(String value) {
    return isCredential(value)
        || (value != null
            && value.length() <= 16384
            && value.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"));
  }

  /**
   * Exact comparison rejects credentials and digests with altered case, including DB collations.
   */
  public static boolean matches(String credential, String stored) {
    if (!isToken(credential) || stored == null) return false;
    String expected = digest(credential);
    return MessageDigest.isEqual(
        expected.getBytes(StandardCharsets.US_ASCII), stored.getBytes(StandardCharsets.US_ASCII));
  }
}
