package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.App;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.springframework.web.util.HtmlUtils;

/**
 * Invitation to create an account. The recipient has no account yet, so there is no known language:
 * the message is written in Spanish and English, and carries the invited app's name and color when
 * the invitation grants a role in an app.
 */
public final class InvitationMail {
  private static final DateTimeFormatter WHEN =
      DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm").withZone(ZoneOffset.UTC);

  public record Message(String subject, String html, String text) {}

  private InvitationMail() {}

  /** {@code app} may be null for an invitation without a role. */
  public static Message render(App app, String inviter, String link, Instant expiresAt) {
    MailBrand brand = app == null ? MailBrand.DEFAULT : MailBrand.of(app);
    String when = WHEN.format(expiresAt) + " (UTC)";
    String subject = "Te han invitado a " + brand.name() + " / You have been invited to " + brand.nameEn();
    String es1 = inviter + " te ha invitado a crear una cuenta en " + brand.name() + ".";
    String es2 = "El enlace caduca el " + when + " y solo sirve una vez. Si no lo esperabas, ignora este mensaje: no se crea nada.";
    String en1 = inviter + " has invited you to create an account on " + brand.nameEn() + ".";
    String en2 = "The link expires on " + when + " and works only once. If you did not expect this, ignore this message: nothing is created.";
    String safeLink = HtmlUtils.htmlEscape(link);
    String button =
        "<p style=\"margin:0 0 20px\"><a href=\""
            + safeLink
            + "\" style=\"display:inline-block;padding:12px 24px;background:"
            + (brand.color() == null ? "#1d5c47" : HtmlUtils.htmlEscape(brand.color()))
            + ";color:#ffffff;text-decoration:none;border-radius:6px;font-weight:bold\">"
            + "Crear mi cuenta / Create my account</a></p>";
    String html =
        OneTimeCodeMail.page(
            brand,
            p(es1, "0 0 8px")
                + p(es2, "0 0 20px;color:#555")
                + button
                + p(en1, "0 0 8px")
                + p(en2, "0;color:#555"));
    String text =
        es1 + "\n" + es2 + "\n\n" + en1 + "\n" + en2 + "\n\nCrear mi cuenta / Create my account: " + link + "\n";
    return new Message(subject, html, text);
  }

  private static String p(String content, String margin) {
    return "<p style=\"margin:" + margin + "\">" + HtmlUtils.htmlEscape(content) + "</p>";
  }
}
