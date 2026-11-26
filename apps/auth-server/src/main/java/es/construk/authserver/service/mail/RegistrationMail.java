package es.construk.authserver.service.mail;

import es.construk.authserver.jpa.entity.App;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.springframework.web.util.HtmlUtils;

/**
 * Mails of the open registration (P2.13). The person has no account yet, so there is no known
 * language: every message is written in Spanish and English, with the app's name and color.
 */
public final class RegistrationMail {
  private static final DateTimeFormatter WHEN =
      DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm").withZone(ZoneOffset.UTC);

  private RegistrationMail() {}

  /** Confirmation link for an address that has no account. */
  public static InvitationMail.Message confirm(App app, String link, Instant expiresAt) {
    MailBrand brand = MailBrand.of(app);
    String when = WHEN.format(expiresAt) + " (UTC)";
    String subject = "Confirma tu correo en " + brand.name() + " / Confirm your email on " + brand.nameEn();
    String es1 = "Has pedido crear una cuenta en " + brand.name() + ".";
    String es2 = "El enlace caduca el " + when + " y solo sirve una vez. Si no has sido tú, ignora este mensaje: no se crea nada.";
    String en1 = "You asked to create an account on " + brand.nameEn() + ".";
    String en2 = "The link expires on " + when + " and works only once. If it was not you, ignore this message: nothing is created.";
    return render(brand, subject, es1, es2, en1, en2, link, "Continuar / Continue");
  }

  /** Notice for an address that already has an account: the link only offers a password reset. */
  public static InvitationMail.Message alreadyRegistered(App app, String recoverLink) {
    MailBrand brand = MailBrand.of(app);
    String subject = "Ya tienes cuenta en " + brand.name() + " / You already have an account on " + brand.nameEn();
    String es1 = "Alguien ha intentado crear una cuenta en " + brand.name() + " con este correo, pero ya tienes una.";
    String es2 = "Si has sido tú, inicia sesión desde la aplicación o recupera tu contraseña si no la recuerdas. Si no, ignora este mensaje.";
    String en1 = "Someone tried to create an account on " + brand.nameEn() + " with this address, but you already have one.";
    String en2 = "If it was you, sign in from the application or reset your password if you do not remember it. If not, ignore this message.";
    return render(brand, subject, es1, es2, en1, en2, recoverLink, "Recuperar contraseña / Reset password");
  }

  private static InvitationMail.Message render(
      MailBrand brand, String subject, String es1, String es2, String en1, String en2, String link, String label) {
    String button =
        "<p style=\"margin:0 0 20px\"><a href=\""
            + HtmlUtils.htmlEscape(link)
            + "\" style=\"display:inline-block;padding:12px 24px;background:"
            + (brand.color() == null ? "#1d5c47" : HtmlUtils.htmlEscape(brand.color()))
            + ";color:#ffffff;text-decoration:none;border-radius:6px;font-weight:bold\">"
            + HtmlUtils.htmlEscape(label)
            + "</a></p>";
    String html =
        OneTimeCodeMail.page(
            brand,
            p(es1, "0 0 8px") + p(es2, "0 0 20px;color:#555") + button + p(en1, "0 0 8px") + p(en2, "0;color:#555"));
    String text = es1 + "\n" + es2 + "\n\n" + en1 + "\n" + en2 + "\n\n" + label + ": " + link + "\n";
    return new InvitationMail.Message(subject, html, text);
  }

  private static String p(String content, String margin) {
    return "<p style=\"margin:" + margin + "\">" + HtmlUtils.htmlEscape(content) + "</p>";
  }
}
