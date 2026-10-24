package es.construk.authserver.util;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;

class UtilityContractsTest {
  @TempDir Path directory;

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = {" ", "\t"})
  void emptyValuesAreHandled(String value) {
    assertTrue(StringUtils.isNullOrEmpty(value));
    assertFalse(StringUtils.isValidDni(value));
    assertFalse(StringUtils.isValidEmail(value));
    assertFalse(StringUtils.isNumeric(value));
    assertEquals(value, StringUtils.normalizeFileName(value));
    assertEquals(value, StringUtils.cleanQuotes(value));
    assertEquals(value, StringUtils.stripLeadingZeros(value));
    assertTrue(StringUtils.toIntegerList(value).isEmpty());
    assertNull(StringUtils.normalizePhoneNumberEs(value));
    assertTrue(StringUtils.containsNormalizedText(null, value));
  }

  @Test
  void validationAndNormalization() {
    assertTrue(StringUtils.isValidDni(" 12345678z "));
    assertFalse(StringUtils.isValidDni("12345678A"));
    assertFalse(StringUtils.isValidDni("1234"));
    assertFalse(StringUtils.isValidDni("A2345678Z"));
    assertTrue(StringUtils.isValidEmail("alice+test@example.test"));
    assertFalse(StringUtils.isValidEmail("alice@example"));
    assertTrue(StringUtils.isNumeric("123"));
    assertFalse(StringUtils.isNumeric("1a"));
    assertEquals("filename.txt", StringUtils.normalizeFileName("file/name?:'\"<>|*.txt"));
    assertEquals("arbol", StringUtils.normalizeForSearch("ÁRBOL"));
    assertEquals("", StringUtils.normalizeForSearch(null));
    assertTrue(StringUtils.containsNormalizedText("Árbol verde", "ARBOL"));
    assertFalse(StringUtils.containsNormalizedText(null, "árbol"));
    assertNull(StringUtils.stripControlChars(null));
    assertEquals("ab", StringUtils.stripControlChars("a\r\n\tb"));
    assertEquals("a b", StringUtils.cleanQuotes("  'a'   \"b\" "));
    assertEquals("", StringUtils.stripLeadingZeros("000"));
    assertEquals("12", StringUtils.stripLeadingZeros("0012"));
    assertEquals("12", StringUtils.stripLeadingZeros("12"));
    assertEquals("Hola Ana", StringUtils.formatPlaceholders("Hola {0}", "Ana"));
    assertNull(StringUtils.truncate(null, 3));
    assertEquals("abc", StringUtils.truncate("abc", 3));
    assertEquals("abc...", StringUtils.truncate("abcdef", 3));
    assertEquals(List.of(1, 2, -3), StringUtils.toIntegerList("1, 2,-3"));
    assertThrows(NumberFormatException.class, () -> StringUtils.toIntegerList("one"));
    for (String phone : List.of("600 123-456", "0034600123456", "+34(600)123456", "34600123456"))
      assertEquals("+34600123456", StringUtils.normalizePhoneNumberEs(phone));
    assertNull(StringUtils.convertEncoding(null, StandardCharsets.UTF_8, StandardCharsets.UTF_8));
    assertEquals("abc", StringUtils.iso8859_1ToUtf8("abc"));
    assertEquals("abc", StringUtils.utf8ToIso8859_1("abc"));
  }

  @Test
  void paddingPreservesTheRequestedWidth() {
    assertEquals("00abc", StringUtils.padLeftOrRight("0", "abc", 5, true));
    assertEquals("abc00", StringUtils.padLeftOrRight("0", "abc", 5, false));
    assertEquals("abc", StringUtils.padLeftOrRight("0", "abcdef", 3, false));
    assertEquals("000", StringUtils.padLeftOrRight("0", null, 3, true));
    assertEquals("", StringUtils.padLeftOrRight("0", null, 0, true));
    assertEquals("abc", StringUtils.padLeftOrRight("0", "abc", 3, true));
    assertEquals("00abc", StringUtils.padLeft("abc", 5, "0"));
    assertEquals("abc", StringUtils.padLeft("abc", 3, "0"));
    assertEquals("abc", StringUtils.padLeft("abcdef", 3, "0"));
    assertEquals("abc  ", StringUtils.padRightWhiteSpaces("abc", 5));
    assertEquals("abc", StringUtils.padRightWhiteSpaces("abcdef", 3));
    assertEquals("abc", StringUtils.padRightWhiteSpaces("abc", 3));
    assertEquals("   ", StringUtils.padRightWhiteSpaces(null, 3));
    assertEquals("", StringUtils.padRightWhiteSpaces(null, 0));
    assertEquals("00012", StringUtils.padLeftZeros("12", 5));
    assertEquals("123", StringUtils.padLeftZeros("123", 2));
    assertEquals("null", StringUtils.padLeftZeros(null, 0));
    assertThrows(IllegalArgumentException.class, () -> StringUtils.padLeftZeros("1", -1));
    assertThrows(IllegalArgumentException.class, () -> StringUtils.padLeftZeros("1", 4097));
  }

  @Test
  void detectsFilesAndReportsMissingFiles() throws Exception {
    Path empty = Files.createFile(directory.resolve("empty"));
    assertEquals("WINDOWS-1252", StringUtils.detectEncoding(empty.toFile()));
    Path utf8 = directory.resolve("utf8");
    Files.writeString(utf8, "áéíóú € 漢字".repeat(3000));
    assertEquals("UTF-8", StringUtils.detectEncoding(utf8.toFile()));
    assertThrows(
        java.io.IOException.class,
        () -> StringUtils.detectEncoding(directory.resolve("missing").toFile()));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://client.test/callback",
        "http://localhost/callback",
        "http://127.0.0.1/callback",
        "http://[::1]/callback",
        "es.construk.app:/callback"
      })
  void acceptsSafeRedirectSchemes(String uri) {
    assertTrue(OAuthUris.isSafeRedirect(uri));
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(
      strings = {
        "/callback",
        "https:/callback",
        "https://user@client.test/callback",
        "https://client.test/#fragment",
        "http://evil.test/",
        "javascript:alert(1)",
        "https://client.test/\n",
        "https://["
      })
  void rejectsUnsafeRedirects(String uri) {
    assertFalse(OAuthUris.isSafeRedirect(uri));
  }

  @Test
  void encodesStateWithoutAddingParameters() {
    assertFalse(OAuthUris.isSafeRedirect("https://client.test/" + "a".repeat(513)));
    assertEquals(
        "https://client.test/?code=a%20b&state=x%26admin%3Dtrue",
        OAuthUris.response("https://client.test/", "code", "a b", "x&admin=true").toString());
    assertEquals(
        "https://client.test/?x=1&error=denied",
        OAuthUris.response("https://client.test/?x=1", "error", "denied", null).toString());
  }

  @Test
  void credentialsAreCaseSensitiveAndOnlyValidCredentialsCanMatch() {
    String token = "AbC_" + "x".repeat(43);
    assertFalse(TokenDigests.matches(token, token));
    assertTrue(TokenDigests.matches(token, TokenDigests.digest(token)));
    assertFalse(TokenDigests.matches(token.toLowerCase(Locale.ROOT), token));
    assertFalse(TokenDigests.matches(token, null));
    assertFalse(TokenDigests.matches("bad", token));
    assertEquals("invalid", TokenDigests.digest("bad"));
    assertFalse(TokenDigests.isCredential("a".repeat(129)));
    assertFalse(TokenDigests.isCredential("a".repeat(42)));
  }
}
