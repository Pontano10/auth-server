package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.App;

/**
 * Name and accent color shown in a mail. The logo is not embedded: many mail clients drop data:
 * images. {@code name} is the Spanish name (subjects and headers lead in Spanish) and {@code
 * nameEn} the one for the English part of bilingual mails; both fall back to the shared title.
 */
record MailBrand(String name, String color, String nameEn) {
  static final MailBrand DEFAULT = new MailBrand(OneTimeCodeMail.BRAND, null);

  /** The same name in both languages. */
  MailBrand(String name, String color) {
    this(name, color, name);
  }

  /** The app's login branding, field by field, falling back to the platform defaults. */
  static MailBrand of(App app) {
    String title = app.getBrandingTitle() == null ? OneTimeCodeMail.BRAND : app.getBrandingTitle();
    return new MailBrand(
        app.getBrandingTitleEs() == null ? title : app.getBrandingTitleEs(),
        app.getBrandingColor(),
        app.getBrandingTitleEn() == null ? title : app.getBrandingTitleEn());
  }
}
