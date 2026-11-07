package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.App;

/** Name and accent color shown in a mail. The logo is not embedded: many mail clients drop data: images. */
record MailBrand(String name, String color) {
  static final MailBrand DEFAULT = new MailBrand(OneTimeCodeMail.BRAND, null);

  /** The app's login branding, field by field, falling back to the platform defaults. */
  static MailBrand of(App app) {
    String title = app.getBrandingTitle();
    return new MailBrand(title == null ? OneTimeCodeMail.BRAND : title, app.getBrandingColor());
  }
}
