package es.construk.authserver.service;

import java.util.Base64;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** P2.2: validation of the per-app login branding. Everything shown is plain text or an image. */
public final class AppBranding {
  public static final int MAX_LOGO_BYTES = 64 * 1024;
  private static final Pattern COLOR = Pattern.compile("#[0-9a-fA-F]{6}");
  private static final Pattern LOGO =
      Pattern.compile("data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})");

  private AppBranding() {}

  public record Values(String title, String color, String message, String logo) {}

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
    String v = value.trim().toLowerCase(java.util.Locale.ROOT);
    if (!v.equals("es") && !v.equals("en")) throw bad("lang");
    return v;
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
    return v.toLowerCase(java.util.Locale.ROOT);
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
    return value.trim();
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
