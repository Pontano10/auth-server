package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.UserProfile;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Language and time zone of the person a mail is for, from their personal data. Without a chosen
 * language the mail keeps its previous wording (Spanish, or Spanish and English where it already
 * carried both); without a time zone, dates stay in UTC.
 */
record MailLocale(Language language, ZoneId zone) {
  enum Language {
    SPANISH,
    ENGLISH,
    UNKNOWN
  }

  static final MailLocale DEFAULT = new MailLocale(Language.UNKNOWN, ZoneOffset.UTC);
  private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm");
  private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("dd/MM/yyyy");

  static MailLocale of(UserProfile profile) {
    if (profile == null) return DEFAULT;
    String locale = profile.getLocale() == null ? "" : profile.getLocale().toLowerCase();
    Language language =
        locale.startsWith("en")
            ? Language.ENGLISH
            : locale.startsWith("es") ? Language.SPANISH : Language.UNKNOWN;
    ZoneId zone = ZoneOffset.UTC;
    if (profile.getTimeZone() != null && !profile.getTimeZone().isBlank()) {
      try {
        zone = ZoneId.of(profile.getTimeZone());
      } catch (DateTimeException ignored) {
        // Validated when saved; an unknown legacy value keeps UTC.
      }
    }
    return new MailLocale(language, zone);
  }

  boolean english() {
    return language == Language.ENGLISH;
  }

  /** Only Spanish when chosen, only English when chosen, both when nothing was chosen. */
  boolean spanishPart() {
    return language != Language.ENGLISH;
  }

  boolean englishPart() {
    return language != Language.SPANISH;
  }

  /** «02/12/2026 10:30 (Europe/Madrid)», or «(UTC)» without a time zone. */
  String dateTime(Instant at) {
    return DATE_TIME.withZone(zone).format(at) + " (" + zoneName() + ")";
  }

  String date(Instant at) {
    return DATE.withZone(zone).format(at) + " (" + zoneName() + ")";
  }

  private String zoneName() {
    return zone.equals(ZoneOffset.UTC) ? "UTC" : zone.getId();
  }
}
