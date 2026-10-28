package es.construk.authserver.web;

/** Short, readable name of a browser such as "Chrome en Windows", taken from its User-Agent. */
public final class BrowserLabel {
  public static final String DEFAULT = "Navegador";
  /** Session attribute holding the label of the browser that signed in. */
  public static final String ATTRIBUTE = BrowserLabel.class.getName();

  private BrowserLabel() {}

  public static String of(String userAgent) {
    if (userAgent == null || userAgent.isBlank()) return DEFAULT;
    String browser = browser(userAgent);
    String system = system(userAgent);
    if (browser == null && system == null) return DEFAULT;
    if (browser == null) return system;
    return system == null ? browser : browser + " en " + system;
  }

  // Order matters: Edge and Opera also say "Chrome", and Chrome also says "Safari".
  private static String browser(String ua) {
    if (ua.contains("Edg/") || ua.contains("EdgA/") || ua.contains("EdgiOS/")) return "Edge";
    if (ua.contains("OPR/") || ua.contains("Opera")) return "Opera";
    if (ua.contains("Firefox/") || ua.contains("FxiOS/")) return "Firefox";
    if (ua.contains("Chrome/") || ua.contains("CriOS/")) return "Chrome";
    if (ua.contains("Safari/")) return "Safari";
    return null;
  }

  // iPhone and iPad user agents also say "like Mac OS X", and Android also says "Linux".
  private static String system(String ua) {
    if (ua.contains("Windows")) return "Windows";
    if (ua.contains("Android")) return "Android";
    if (ua.contains("iPhone") || ua.contains("iPad")) return "iOS";
    if (ua.contains("Mac OS X") || ua.contains("Macintosh")) return "macOS";
    if (ua.contains("CrOS")) return "ChromeOS";
    if (ua.contains("Linux")) return "Linux";
    return null;
  }
}
