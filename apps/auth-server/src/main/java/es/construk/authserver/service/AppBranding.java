package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.App;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** P2.2: validation of the per-app login branding. Everything shown is plain text or an image. */
public final class AppBranding {
  public static final int MAX_LOGO_BYTES = 64 * 1024;
  private static final Pattern COLOR = Pattern.compile("#[0-9a-fA-F]{6}");
  private static final Pattern LOGO =
      Pattern.compile("data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})");

  private AppBranding() {}

  public record Values(String title, String color, String message, String logo) {}

  /** Title and message of one language; either may be absent. */
  public record Texts(String title, String message) {}

  /** Languages with their own login texts; the same ones the hosted pages speak. */
  public static final List<String> LANGUAGES = List.of("es", "en");

  /** Blank values clear the field; invalid ones are rejected with 400. */
  public static Values validate(Values in) {
    return new Values(
        text(in.title(), 80, "title"),
        color(in.color()),
        text(in.message(), 280, "message"),
        logo(in.logo()));
  }

  /** The default page language of an app: blank clears it, otherwise "es" or "en". */
  public static String lang(String value) {
    if (value == null || value.isBlank()) return null;
    String v = value.trim().toLowerCase(Locale.ROOT);
    if (!v.equals("es") && !v.equals("en")) throw bad("lang");
    return v;
  }

  /**
   * Per-language texts: keys must be a supported language, values follow the same rules as the
   * shared title and message. Blank entries are dropped, so the result only holds what is set.
   */
  public static Map<String, Texts> validateTexts(Map<String, Texts> in) {
    Map<String, Texts> out = new TreeMap<>();
    if (in == null) return out;
    in.forEach(
        (key, value) -> {
          String lang = key == null ? "" : key.trim().toLowerCase(Locale.ROOT);
          if (!LANGUAGES.contains(lang)) throw bad("texts");
          if (value == null) return;
          var t = new Texts(text(value.title(), 80, "title"), text(value.message(), 280, "message"));
          if (t.title() != null || t.message() != null) out.put(lang, t);
        });
    return out;
  }

  /** Stores the per-language texts; a language left out is cleared. */
  public static void storeTexts(App app, Map<String, Texts> texts) {
    var es = texts.getOrDefault("es", new Texts(null, null));
    var en = texts.getOrDefault("en", new Texts(null, null));
    app.setBrandingTitleEs(es.title());
    app.setBrandingMessageEs(es.message());
    app.setBrandingTitleEn(en.title());
    app.setBrandingMessageEn(en.message());
  }

  /** The per-language texts stored for an app, only the languages that have some. */
  public static Map<String, Texts> texts(App app) {
    Map<String, Texts> texts = new TreeMap<>();
    if (app.getBrandingTitleEs() != null || app.getBrandingMessageEs() != null)
      texts.put("es", new Texts(app.getBrandingTitleEs(), app.getBrandingMessageEs()));
    if (app.getBrandingTitleEn() != null || app.getBrandingMessageEn() != null)
      texts.put("en", new Texts(app.getBrandingTitleEn(), app.getBrandingMessageEn()));
    return texts;
  }

  /** Themes a palette may set: the ones the hosted pages follow from the system preference. */
  public static final List<String> PALETTE_THEMES = List.of("light", "dark");

  /** Colours of a theme a palette may set; each maps to one CSS variable of the hosted pages. */
  public static final List<String> PALETTE_KEYS =
      List.of(
          "background", "surface", "surfaceAlt", "border", "borderStrong",
          "accent", "accentHover", "accentSoft", "band", "link");

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final TypeReference<Map<String, Map<String, String>>> PALETTE_TYPE =
      new TypeReference<>() {};

  /**
   * Light and dark colours: themes and keys from a closed list, values {@code #rrggbb}. Blank
   * values and empty themes are dropped, so the result only holds what is set.
   */
  public static Map<String, Map<String, String>> validatePalette(Map<String, Map<String, String>> in) {
    Map<String, Map<String, String>> out = new TreeMap<>();
    if (in == null) return out;
    in.forEach(
        (theme, colours) -> {
          if (theme == null || !PALETTE_THEMES.contains(theme)) throw bad("palette");
          if (colours == null) return;
          Map<String, String> one = new TreeMap<>();
          colours.forEach(
              (key, value) -> {
                if (key == null || !PALETTE_KEYS.contains(key)) throw bad("palette");
                String c = color(value);
                if (c != null) one.put(key, c);
              });
          if (!one.isEmpty()) out.put(theme, one);
        });
    return out;
  }

  /** Stores a validated palette; an empty one clears it. */
  public static void storePalette(App app, Map<String, Map<String, String>> palette) {
    app.setBrandingPalette(palette.isEmpty() ? null : JSON.writeValueAsString(palette));
  }

  /** The palette stored for an app; empty when none (or when the column holds something else). */
  public static Map<String, Map<String, String>> palette(App app) {
    String raw = app.getBrandingPalette();
    if (raw == null || raw.isBlank()) return new TreeMap<>();
    try {
      return validatePalette(JSON.readValue(raw, PALETTE_TYPE));
    } catch (JacksonException | ResponseStatusException ex) {
      return new TreeMap<>();
    }
  }

  /** Footer text: up to 80 characters without control characters; blank clears it. */
  public static String footer(String value) {
    return text(value, 80, "footer");
  }

  private static String text(String value, int max, String field) {
    if (value == null || value.isBlank()) return null;
    String v = value.trim();
    if (v.length() > max || v.codePoints().anyMatch(Character::isISOControl)) throw bad(field);
    return v;
  }

  private static String color(String value) {
    if (value == null || value.isBlank()) return null;
    String v = value.trim();
    if (!COLOR.matcher(v).matches()) throw bad("color");
    return v.toLowerCase(Locale.ROOT);
  }

  private static String logo(String value) {
    if (value == null || value.isBlank()) return null;
    var m = LOGO.matcher(value.trim());
    if (!m.matches() || value.length() > MAX_LOGO_BYTES * 2) throw bad("logo");
    byte[] bytes;
    try {
      bytes = Base64.getDecoder().decode(m.group(2));
    } catch (IllegalArgumentException ex) {
      throw bad("logo");
    }
    if (bytes.length > MAX_LOGO_BYTES || !magicMatches(m.group(1), bytes))
      throw bad("logo");
    // ASVS 5.2.6 and 14.2.8: no oversized pictures, no metadata kept.
    byte[] clean;
    try {
      clean = es.construk.authserver.security.ImageSafety.sanitize(m.group(1), bytes);
    } catch (es.construk.authserver.security.ImageSafety.UnsafeImageException ex) {
      throw bad("logo");
    }
    return Arrays.equals(clean, bytes)
        ? value.trim()
        : "data:image/" + m.group(1) + ";base64," + Base64.getEncoder().encodeToString(clean);
  }

  /** The declared type must match the bytes, so a script or SVG cannot pass as an image. */
  private static boolean magicMatches(String type, byte[] b) {
    return switch (type) {
      case "png" -> startsWith(b, 0, 0x89, 'P', 'N', 'G');
      case "jpeg" -> startsWith(b, 0, 0xFF, 0xD8, 0xFF);
      default -> startsWith(b, 0, 'R', 'I', 'F', 'F') && startsWith(b, 8, 'W', 'E', 'B', 'P');
    };
  }

  private static boolean startsWith(byte[] b, int offset, int... signature) {
    for (int i = 0; i < signature.length; i++)
      if (offset + i >= b.length || (b[offset + i] & 0xFF) != signature[i]) return false;
    return true;
  }

  private static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid branding " + field);
  }
}
