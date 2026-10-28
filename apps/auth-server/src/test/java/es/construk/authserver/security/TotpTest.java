package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class TotpTest {
  /** RFC 6238 appendix B, SHA-1, secret "12345678901234567890", last six digits of 8. */
  private static final String SECRET = Totp.base32("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

  @Test
  void matchesRfc6238Vectors() {
    assertEquals("287082", Totp.codeAt(SECRET, 59));
    assertEquals("081804", Totp.codeAt(SECRET, 1111111109L));
    assertEquals("050471", Totp.codeAt(SECRET, 1111111111L));
    assertEquals("005924", Totp.codeAt(SECRET, 1234567890L));
    assertEquals("279037", Totp.codeAt(SECRET, 2000000000L));
  }

  @Test
  void acceptsOnlyTheDriftWindowAndReportsTheStep() {
    long now = 1111111109L;
    String code = Totp.codeAt(SECRET, now);
    assertEquals(Totp.step(now), Totp.match(SECRET, code, now));
    assertEquals(Totp.step(now), Totp.match(SECRET, code, now + 30));
    assertEquals(Totp.step(now), Totp.match(SECRET, code, now - 30));
    assertEquals(-1, Totp.match(SECRET, code, now + 90));
  }

  @Test
  void rejectsMalformedCodes() {
    for (String bad : new String[] {null, "", "12345", "1234567", "abcdef", "12 456"})
      assertEquals(-1, Totp.match(SECRET, bad, 59), String.valueOf(bad));
  }

  @Test
  void base32RoundTripsAndRejectsForeignCharacters() {
    String secret = Totp.newSecret();
    assertEquals(32, secret.length());
    assertEquals(secret, Totp.base32(Totp.decode(secret)));
    assertNotEquals(secret, Totp.newSecret());
    assertThrows(IllegalArgumentException.class, () -> Totp.decode("abc1"));
  }

  @Test
  void buildsAnOtpauthUriThatEscapesTheLabel() {
    String uri = Totp.uri("Auth Server", "ana+x@example.org", "ABC234");
    assertEquals(
        "otpauth://totp/Auth%20Server:ana%2Bx%40example.org?secret=ABC234&issuer=Auth%20Server"
            + "&algorithm=SHA1&digits=6&period=30",
        uri);
  }
}
