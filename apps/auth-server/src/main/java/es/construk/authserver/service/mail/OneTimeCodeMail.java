package es.construk.authserver.service.mail;

import java.time.Instant;
import org.springframework.web.util.HtmlUtils;

/**
 * Spanish copy for the mails that carry a one-time code.
 *
 * <p>The code leads the subject (short numeric codes only), and appears once, unseparated and on
 * the same line as the sentence that introduces it, in both the HTML and the plain-text part so
 * that mail clients such as Gmail can detect it. The text part repeats the HTML sentence verbatim.
 */
final class OneTimeCodeMail {
  static final String BRAND = "construk.es";
  static final String CODE_SENTENCE = "Tu código de verificación es: ";
  static final String CODE_SENTENCE_EN = "Your verification code is: ";

  record Rendered(String subject, String html, String text) {}

  private OneTimeCodeMail() {}

  /** Short numeric code (sign-in MFA or address verification). */
  static Rendered numeric(String purposeInSubject, String code, String validity, String ignoreHint) {
    return numeric(purposeInSubject, code, validity, ignoreHint, MailBrand.DEFAULT);
  }

  static Rendered numeric(
      String purposeInSubject, String code, String validity, String ignoreHint, MailBrand brand) {
    // The code leads the subject («123456 es tu código…»): the pattern mail clients (Gmail, Apple
    // Mail, Outlook) recognise to offer «copy code» right from the notification or the list.
    String subject = code + " es tu código de " + purposeInSubject + " de " + brand.name();
    return numeric(subject, CODE_SENTENCE, code, validity, ignoreHint, brand);
  }

  /** English copy for someone who chose English in their personal data. */
  static Rendered numericEnglish(
      String purposeInSubject, String code, String validity, String ignoreHint, MailBrand brand) {
    String subject = code + " is your " + purposeInSubject + " code for " + brand.name();
    return numeric(subject, CODE_SENTENCE_EN, code, validity, ignoreHint, brand);
  }

  private static Rendered numeric(
      String subject,
      String sentence,
      String code,
      String validity,
      String ignoreHint,
      MailBrand brand) {
    String html =
        page(
            brand,
            "<p style=\"margin:0 0 16px\">"
                + sentence
                + "<strong style=\"font-size:28px;letter-spacing:normal\">"
                + code
                + "</strong></p><p style=\"margin:0 0 8px\">"
                + HtmlUtils.htmlEscape(validity)
                + "</p><p style=\"margin:0;color:#555\">"
                + HtmlUtils.htmlEscape(ignoreHint)
                + "</p>");
    String text = sentence + code + "\n\n" + validity + "\n" + ignoreHint + "\n";
    return new Rendered(subject, html, text);
  }

  /**
   * Password recovery: the long credential is never placed in the subject, and the link carries it
   * in the URL fragment, which browsers do not send to servers or proxies.
   */
  static Rendered recovery(String credential, String link, Instant expiresAt) {
    return recovery(credential, link, expiresAt, MailLocale.DEFAULT);
  }

  static Rendered recovery(String credential, String link, Instant expiresAt, MailLocale locale) {
    if (locale.english()) return recoveryEnglish(credential, link, expiresAt, locale);
    String subject = "Recuperación de contraseña de " + BRAND;
    String expiry =
        "Caduca el " + locale.dateTime(expiresAt) + " y solo puede usarse una vez.";
    String hint =
        "Si no lo solicitaste, ignora este mensaje: tu contraseña no ha cambiado. No compartas"
            + " este código.";
    String safeLink = HtmlUtils.htmlEscape(link);
    String html =
        page(
            MailBrand.DEFAULT,
            "<p style=\"margin:0 0 16px\">Tu código de recuperación es:</p>"
                + "<p style=\"margin:0 0 20px\"><code style=\"font-size:15px;word-break:break-all\">"
                + credential
                + "</code></p><p style=\"margin:0 0 20px\"><a href=\""
                + safeLink
                + "\" style=\"display:inline-block;padding:12px 24px;background:#1d5c47;"
                + "color:#ffffff;text-decoration:none;border-radius:6px;font-weight:bold\">"
                + "Recuperar contraseña</a></p><p style=\"margin:0 0 8px\">Al abrir el botón se"
                + " rellena el código; después tendrás que elegir tu contraseña nueva y"
                + " confirmar.</p><p style=\"margin:0 0 8px\">"
                + expiry
                + "</p><p style=\"margin:0;color:#555\">"
                + HtmlUtils.htmlEscape(hint)
                + "</p>");
    String text =
        "Tu código de recuperación es: "
            + credential
            + "\n\nRecuperar contraseña: "
            + link
            + "\n\nAl abrir el enlace se rellena el código; después tendrás que elegir tu"
            + " contraseña nueva y confirmar.\n"
            + expiry
            + "\n"
            + hint
            + "\n";
    return new Rendered(subject, html, text);
  }

  private static Rendered recoveryEnglish(
      String credential, String link, Instant expiresAt, MailLocale locale) {
    String subject = "Password recovery for " + BRAND;
    String expiry = "It expires on " + locale.dateTime(expiresAt) + " and can be used only once.";
    String hint =
        "If you did not ask for it, ignore this message: your password has not changed. Do not"
            + " share this code.";
    String safeLink = HtmlUtils.htmlEscape(link);
    String html =
        page(
            MailBrand.DEFAULT,
            "<p style=\"margin:0 0 16px\">Your recovery code is:</p>"
                + "<p style=\"margin:0 0 20px\"><code style=\"font-size:15px;word-break:break-all\">"
                + credential
                + "</code></p><p style=\"margin:0 0 20px\"><a href=\""
                + safeLink
                + "\" style=\"display:inline-block;padding:12px 24px;background:#1d5c47;"
                + "color:#ffffff;text-decoration:none;border-radius:6px;font-weight:bold\">"
                + "Recover password</a></p><p style=\"margin:0 0 8px\">The button fills in the"
                + " code; then choose your new password and confirm.</p><p style=\"margin:0 0 8px\">"
                + expiry
                + "</p><p style=\"margin:0;color:#555\">"
                + HtmlUtils.htmlEscape(hint)
                + "</p>");
    String text =
        "Your recovery code is: "
            + credential
            + "\n\nRecover password: "
            + link
            + "\n\nThe link fills in the code; then choose your new password and confirm.\n"
            + expiry
            + "\n"
            + hint
            + "\n";
    return new Rendered(subject, html, text);
  }

  static String page(MailBrand brand, String content) {
    String accent = brand.color() == null ? "" : "border-top:4px solid " + brand.color() + ";padding-top:12px;";
    String heading =
        brand == MailBrand.DEFAULT
            ? ""
            : "<p style=\"margin:0 0 16px;font-weight:bold\">"
                + HtmlUtils.htmlEscape(brand.name())
                + "</p>";
    return "<div style=\"font-family:Arial,Helvetica,sans-serif;font-size:16px;color:#111;"
        + accent
        + "\">"
        + heading
        + content
        + "</div>";
  }
}
