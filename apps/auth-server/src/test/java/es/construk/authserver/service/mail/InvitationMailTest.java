package es.construk.authserver.service.mail;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.App;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class InvitationMailTest {
  static final Instant EXPIRES = Instant.parse("2026-11-14T10:30:00Z");
  static final String LINK = "https://auth.test/auth-server/invitation.html#id.secret";

  @Test
  void withoutAppItUsesThePlatformNameInBothLanguages() {
    var mail = InvitationMail.render(null, "ana", LINK, EXPIRES);
    assertEquals("Te han invitado a construk.es / You have been invited to construk.es", mail.subject());
    assertTrue(mail.html().contains("ana te ha invitado a crear una cuenta en construk.es."));
    assertTrue(mail.html().contains("ana has invited you to create an account on construk.es."));
    assertTrue(mail.html().contains("14/11/2026 10:30 (UTC)"));
    assertTrue(mail.html().contains("href=\"" + LINK + "\""));
    assertTrue(mail.html().contains("background:#1d5c47"));
    assertTrue(mail.text().contains("Crear mi cuenta / Create my account: " + LINK));
  }

  @Test
  void anAppWithBrandingColorsAndNamesTheMail() {
    var app = new App();
    app.setBrandingTitle("Tienda");
    app.setBrandingColor("#aa0000");
    var mail = InvitationMail.render(app, "ana", LINK, EXPIRES);
    assertTrue(mail.subject().contains("Tienda"));
    assertTrue(mail.html().contains("background:#aa0000"));
    assertTrue(mail.html().contains("border-top:4px solid #aa0000"));
  }

  @Test
  void aBrandlessAppFallsBackToTheDefaults() {
    var mail = InvitationMail.render(new App(), "<b>ana</b>", LINK, EXPIRES);
    assertTrue(mail.subject().contains("construk.es"));
    assertFalse(mail.html().contains("<b>ana</b>"), "the inviter name is escaped");
    assertTrue(mail.html().contains("background:#1d5c47"));
  }

  @Test
  void eachLanguageUsesItsOwnTitleWhenTheAppHasOne() {
    var app = new App();
    app.setBrandingTitle("Tienda");
    app.setBrandingTitleEn("Shop");
    var mail = InvitationMail.render(app, "ana", LINK, EXPIRES);
    assertEquals("Te han invitado a Tienda / You have been invited to Shop", mail.subject());
    assertTrue(mail.html().contains("crear una cuenta en Tienda."));
    assertTrue(mail.html().contains("create an account on Shop."));
    var registration = RegistrationMail.confirm(app, LINK, EXPIRES);
    assertEquals("Confirma tu correo en Tienda / Confirm your email on Shop", registration.subject());
    assertTrue(RegistrationMail.alreadyRegistered(app, LINK).text().contains("account on Shop with"));
  }
}
