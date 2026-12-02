package es.construk.authserver.service.mail;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class OneTimeCodeMailTest {
  @Test
  void signInCodeIsInTheSubjectAndRepeatedUnseparatedInHtmlAndText() {
    var mail =
        OneTimeCodeMail.numeric(
            "inicio de sesión", "123456", "Caduca en 3 minutos desde tu solicitud.", "Ignóralo.");
    assertEquals("123456 es tu código de inicio de sesión de construk.es", mail.subject());
    assertTrue(mail.text().startsWith("Tu código de verificación es: 123456\n"));
    assertTrue(
        Pattern.compile("Tu código de verificación es: <strong[^>]*>123456</strong>")
            .matcher(mail.html())
            .find());
    assertTrue(mail.text().contains("Caduca en 3 minutos") && mail.html().contains("Caduca en 3"));
    assertFalse(mail.html().contains("<script"));
  }

  @Test
  void verificationCodeUsesTheSameSentence() {
    var mail = OneTimeCodeMail.numeric("verificación", "12345678", "Caduca en diez minutos.", "x");
    assertEquals("12345678 es tu código de verificación de construk.es", mail.subject());
    assertTrue(mail.text().contains("Tu código de verificación es: 12345678"));
    assertTrue(mail.html().contains("Tu código de verificación es: <strong"));
  }

  @Test
  void recoveryEscapesTheLinkKeepsTheSecretOutOfTheSubjectAndOffersAButton() {
    String credential = "0123abcd-0000-0000-0000-000000000000." + "A".repeat(43);
    String link = "https://auth.example.test/auth-server/recover.html#credential=" + credential;
    var mail = OneTimeCodeMail.recovery(credential, link, Instant.parse("2026-11-05T21:15:00Z"));
    assertFalse(mail.subject().contains(credential));
    assertTrue(mail.html().contains(">Recuperar contraseña</a>"));
    assertTrue(mail.text().contains("Recuperar contraseña: " + link));
    assertTrue(mail.text().contains("Caduca el 05/11/2026 21:15 (UTC)"));
  }

  @Test
  void brandedMailNamesTheAppEscapesItAndKeepsTheCodeSentence() {
    var mail =
        OneTimeCodeMail.numeric(
            "inicio de sesión", "123456", "v", "i", new MailBrand("A <b>&", "#abcdef"));
    assertEquals("123456 es tu código de inicio de sesión de A <b>&", mail.subject());
    assertTrue(mail.html().contains("A &lt;b&gt;&amp;"));
    assertTrue(mail.html().contains("border-top:4px solid #abcdef"));
    var noColor =
        OneTimeCodeMail.numeric("x", "123456", "v", "i", new MailBrand("Solo nombre", null));
    assertFalse(noColor.html().contains("border-top"));
    assertTrue(noColor.html().contains("Solo nombre"));
  }

  @Test
  void brandOfAnAppUsesItsFieldsAndFallsBackToTheDefaultName() {
    var app = new es.construk.authserver.jpa.entity.App();
    assertEquals(new MailBrand("construk.es", null), MailBrand.of(app));
    app.setBrandingTitle("Otra");
    app.setBrandingColor("#000000");
    assertEquals(new MailBrand("Otra", "#000000"), MailBrand.of(app));
    // P2.2: per-language titles replace the shared one in their language only.
    app.setBrandingTitleEn("Other");
    assertEquals(new MailBrand("Otra", "#000000", "Other"), MailBrand.of(app));
    app.setBrandingTitleEs("Otra ES");
    assertEquals(new MailBrand("Otra ES", "#000000", "Other"), MailBrand.of(app));
  }

  @Test
  void englishCopyAndTheTimeZoneOfThePerson() {
    var mail =
        OneTimeCodeMail.numericEnglish("sign-in", "123456", "Soon.", "Ignore it.", MailBrand.DEFAULT);
    assertEquals("123456 is your sign-in code for construk.es", mail.subject());
    assertTrue(mail.text().startsWith("Your verification code is: 123456\n"));

    var profile = new es.construk.authserver.jpa.entity.UserProfile("u");
    profile.setLocale("en-GB");
    profile.setTimeZone("Europe/Madrid");
    var locale = MailLocale.of(profile);
    assertTrue(locale.english());
    assertFalse(locale.spanishPart());
    var recovery =
        OneTimeCodeMail.recovery(
            "c", "https://auth.example.test/r#credential=c", Instant.parse("2026-11-05T21:15:00Z"), locale);
    assertTrue(recovery.text().contains("It expires on 05/11/2026 22:15 (Europe/Madrid)"));
    assertTrue(recovery.html().contains(">Recover password</a>"));

    // Nothing chosen: previous behaviour (Spanish, or both where the mail had both; UTC).
    assertSame(MailLocale.DEFAULT, MailLocale.of(null));
    var unknown = MailLocale.of(new es.construk.authserver.jpa.entity.UserProfile("v"));
    assertTrue(unknown.spanishPart() && unknown.englishPart());
    assertEquals("05/11/2026 21:15 (UTC)", unknown.dateTime(Instant.parse("2026-11-05T21:15:00Z")));
    profile.setLocale("es");
    profile.setTimeZone("Not/AZone");
    assertFalse(MailLocale.of(profile).englishPart());
    assertEquals("05/11/2026 (UTC)", MailLocale.of(profile).date(Instant.parse("2026-11-05T21:15:00Z")));
  }
}
