package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.assertEquals;

import es.construk.authserver.web.BrowserLabel;
import org.junit.jupiter.api.Test;

class BrowserLabelTest {
  @Test
  void namesCommonBrowsersAndSystems() {
    assertEquals(
        "Chrome en Windows",
        BrowserLabel.of("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/129.0 Safari/537.36"));
    assertEquals(
        "Edge en Windows",
        BrowserLabel.of("Mozilla/5.0 (Windows NT 10.0) Chrome/129.0 Safari/537.36 Edg/129.0"));
    assertEquals(
        "Safari en iOS",
        BrowserLabel.of("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1"));
    assertEquals(
        "Chrome en Android",
        BrowserLabel.of("Mozilla/5.0 (Linux; Android 14) Chrome/129.0 Mobile Safari/537.36"));
    assertEquals(
        "Firefox en macOS",
        BrowserLabel.of("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:130.0) Gecko/20100101 Firefox/130.0"));
    assertEquals("Opera en Linux", BrowserLabel.of("Mozilla/5.0 (X11; Linux x86_64) Chrome/129 OPR/115"));
    assertEquals("ChromeOS", BrowserLabel.of("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)"));
  }

  @Test
  void fallsBackToAGenericNameWhenThereIsNothingToRecognise() {
    assertEquals("Navegador", BrowserLabel.of(null));
    assertEquals("Navegador", BrowserLabel.of("  "));
    assertEquals("Navegador", BrowserLabel.of("curl/8.0"));
  }

  @Test
  void recognisesTheOtherUserAgentFamilies() {
    assertEquals("Edge en Android", BrowserLabel.of("Mozilla/5.0 (Linux; Android 14) EdgA/129.0"));
    assertEquals("Edge en iOS", BrowserLabel.of("Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) EdgiOS/129.0"));
    assertEquals("Opera en Windows", BrowserLabel.of("Opera/9.80 (Windows NT 6.1)"));
    assertEquals("Firefox en iOS", BrowserLabel.of("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) FxiOS/130.0"));
    assertEquals("Chrome en iOS", BrowserLabel.of("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) CriOS/129.0"));
    assertEquals("Safari en macOS", BrowserLabel.of("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Safari/605.1"));
    assertEquals("Safari", BrowserLabel.of("Mozilla/5.0 (compatible) Safari/605.1"));
    assertEquals("Linux", BrowserLabel.of("Mozilla/5.0 (X11; Linux x86_64)"));
    assertEquals("Windows", BrowserLabel.of("SomeClient (Windows)"));
    assertEquals("Android", BrowserLabel.of("SomeClient (Android)"));
  }
}
