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
    return compose(
        brand,
        link,
        inviter + " te ha invitado a crear una cuenta en " + brand.name() + ".",
        "El enlace caduca el " + when + " y solo sirve una vez. Si no lo esperabas, ignora este mensaje: no se crea nada.",
        inviter + " has invited you to create an account on " + brand.nameEn() + ".",
        "The link expires on " + when + " and works only once. If you did not expect this, ignore this message: nothing is created.",
        "Crear mi cuenta / Create my account");
  }

  /**
   * P2.29: the address already has an account. Same subject and layout as {@link #render}; the
   * link adds the access to that account instead of creating one.
   */
  public static Message renderAccess(App app, String inviter, String link, Instant expiresAt) {
    MailBrand brand = app == null ? MailBrand.DEFAULT : MailBrand.of(app);
    String when = WHEN.format(expiresAt) + " (UTC)";
    return compose(
        brand,
        link,
        inviter + " te ha dado acceso a " + brand.name() + ". Ya tienes una cuenta con este correo: abre el enlace para aceptarlo y entra después como siempre.",
        "El enlace caduca el " + when + " y solo sirve una vez. Si no lo esperabas, ignora este mensaje: no cambia nada en tu cuenta.",
        inviter + " has given you access to " + brand.nameEn() + ". You already have an account with this email: open the link to accept it, then sign in as usual.",
        "The link expires on " + when + " and works only once. If you did not expect this, ignore this message: nothing changes in your account.",
        "Aceptar el acceso / Accept the access");
  }

  private static Message compose(
      MailBrand brand, String link, String es1, String es2, String en1, String en2, String action) {
    String subject = "Te han invitado a " + brand.name() + " / You have been invited to " + brand.nameEn();
    String safeLink = HtmlUtils.htmlEscape(link);
    String button =
        "<p style=\"margin:0 0 20px\"><a href=\""
            + safeLink
            + "\" style=\"display:inline-block;padding:12px 24px;background:"
            + (brand.color() == null ? "#1d5c47" : HtmlUtils.htmlEscape(brand.color()))
            + ";color:#ffffff;text-decoration:none;border-radius:6px;font-weight:bold\">"
            + HtmlUtils.htmlEscape(action)
            + "</a></p>";
    String html =
        OneTimeCodeMail.page(
            brand,
            p(es1, "0 0 8px")
                + p(es2, "0 0 20px;color:#555")
                + button
                + p(en1, "0 0 8px")
                + p(en2, "0;color:#555"));
    String text =
        es1 + "\n" + es2 + "\n\n" + en1 + "\n" + en2 + "\n\n" + action + ": " + link + "\n";
    return new Message(subject, html, text);
  }

  private static String p(String content, String margin) {
    return "<p style=\"margin:" + margin + "\">" + HtmlUtils.htmlEscape(content) + "</p>";
  }
}
