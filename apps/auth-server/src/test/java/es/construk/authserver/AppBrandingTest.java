package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.controller.AppBrandingController;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.AppBranding;
import es.construk.authserver.service.AuditLogService;
import java.util.Base64;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.server.ResponseStatusException;

class AppBrandingTest {
  private static String png() {
    byte[] b = es.construk.authserver.security.TestImages.png(2, 2);
    return "data:image/png;base64," + Base64.getEncoder().encodeToString(b);
  }

  private static AppBranding.Values v(String t, String c, String m, String l) {
    return new AppBranding.Values(t, c, m, l);
  }

  @Test
  void blankValuesClearAndValidOnesAreNormalised() {
    var empty = AppBranding.validate(v(null, " ", "", null));
    assertNull(empty.title());
    assertNull(empty.color());
    assertNull(empty.message());
    assertNull(empty.logo());
    var ok = AppBranding.validate(v(" Acme ", "#AABBCC", "Hola", png()));
    assertEquals("Acme", ok.title());
    assertEquals("#aabbcc", ok.color());
    assertEquals(png(), ok.logo());
  }

  @Test
  void rejectsUnsafeValues() {
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v("x".repeat(81), null, null, null)));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v("a\nb", null, null, null)));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, "red", null, null)));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, "y".repeat(281), null)));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "https://x.test/a.png")));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/svg+xml;base64,PHN2Zz4=")));
    // PNG label over non-PNG bytes
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/png;base64," + Base64.getEncoder().encodeToString(new byte[32]))));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/png;base64,AAA=" + "A")));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/png;base64," + "A".repeat(AppBranding.MAX_LOGO_BYTES * 2))));
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/png;base64,iVBO")));
    var big = new byte[AppBranding.MAX_LOGO_BYTES + 1];
    big[0] = (byte) 0x89; big[1] = 'P'; big[2] = 'N'; big[3] = 'G';
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/png;base64," + Base64.getEncoder().encodeToString(big))));
  }

  @Test
  void acceptsJpegAndWebpByTheirSignature() {
    byte[] jpg = es.construk.authserver.security.TestImages.jpeg(2, 2);
    assertNotNull(AppBranding.validate(v(null, null, null, "data:image/jpeg;base64," + Base64.getEncoder().encodeToString(jpg))).logo());
    byte[] webp = es.construk.authserver.security.TestImages.webp();
    assertNotNull(AppBranding.validate(v(null, null, null, "data:image/webp;base64," + Base64.getEncoder().encodeToString(webp))).logo());
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/webp;base64," + Base64.getEncoder().encodeToString(jpg))));
    byte[] riffOnly = new byte[16];
    riffOnly[0] = 'R'; riffOnly[1] = 'I'; riffOnly[2] = 'F'; riffOnly[3] = 'F';
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/webp;base64," + Base64.getEncoder().encodeToString(riffOnly))));
    // Right signature, broken structure: refused (ASVS 5.2.6).
    byte[] fakeJpeg = new byte[16];
    fakeJpeg[0] = (byte) 0xFF; fakeJpeg[1] = (byte) 0xD8; fakeJpeg[2] = (byte) 0xFF;
    assertThrows(ResponseStatusException.class, () -> AppBranding.validate(v(null, null, null, "data:image/jpeg;base64," + Base64.getEncoder().encodeToString(fakeJpeg))));
  }

  @Test
  void controllerStoresAndShowsOnlyConfiguredFields() {
    var apps = mock(AppRepository.class);
    var clients = mock(ClientRepository.class);
    var audit = mock(AuditLogService.class);
    var controller = new AppBrandingController(apps, clients, audit, mock(es.construk.authserver.service.MachineBrandService.class));
    var app = new App();
    app.setCode("A1");
    when(apps.findByCode("A1")).thenReturn(Optional.of(app));
    when(apps.findByCode("nope")).thenReturn(Optional.empty());

    var saved = controller.put("A1", new AppBrandingController.BrandingBody("Acme", "#112233", null, null));
    assertEquals(java.util.Map.of("title", "Acme", "color", "#112233"), saved);
    assertEquals(saved, controller.get("A1"));
    verify(audit).record("UPDATE_APP_BRANDING", "APP", "A1", "A1", null);
    assertThrows(ResponseStatusException.class, () -> controller.get("nope"));

    var english = controller.put("A1", new AppBrandingController.BrandingBody("Acme", null, null, null, " EN "));
    assertEquals(java.util.Map.of("title", "Acme", "lang", "en"), english);
    assertThrows(
        ResponseStatusException.class,
        () -> controller.put("A1", new AppBrandingController.BrandingBody(null, null, null, null, "fr")));
    assertEquals("en", app.getBrandingLang(), "a rejected update changes nothing");
    assertNull(AppBranding.lang(" "));
    assertEquals("es", AppBranding.lang("ES"));

    // Login page: no transaction in the session means no branding.
    assertTrue(controller.loginBranding(new MockHttpServletRequest()).isEmpty());
  }

  @Test
  void loginBrandingReadsTheClientOfTheCallersOwnTransaction() {
    var apps = mock(AppRepository.class);
    var clients = mock(ClientRepository.class);
    var controller = new AppBrandingController(apps, clients, mock(AuditLogService.class), mock(es.construk.authserver.service.MachineBrandService.class));
    var session = new org.springframework.mock.web.MockHttpSession();
    var authorize =
        new es.construk.authserver.data.request.AuthorizeRequest(
            null, "c1", null, null, null, null, null, null, null, null, null, null, null, null,
            null);
    var flow = es.construk.authserver.web.PreAuthContext.start(session, authorize, null);
    var request = new MockHttpServletRequest();
    request.setSession(session);
    request.setParameter("transaction_id", flow.getTransactionId());

    // Unknown client, client without app, and client with a fully branded app.
    when(clients.findById("c1")).thenReturn(Optional.empty());
    assertTrue(controller.loginBranding(request).isEmpty());
    var client = new Client();
    when(clients.findById("c1")).thenReturn(Optional.of(client));
    assertTrue(controller.loginBranding(request).isEmpty());
    var app = new App();
    app.setBrandingTitle("Acme");
    app.setBrandingColor("#112233");
    app.setBrandingMessage("Hola");
    app.setBrandingLogo(png());
    client.setApp(app);
    var view = controller.loginBranding(request);
    assertEquals(4, view.size());
    assertEquals("Hola", view.get("message"));
    assertEquals(png(), view.get("logo"));
    // A clearing update empties every field again.
    when(apps.findByCode("A1")).thenReturn(Optional.of(app));
    assertTrue(controller.put("A1", new AppBrandingController.BrandingBody("", "", "", "")).isEmpty());
  }

  @Test
  void perLanguageTextsAreValidatedStoredAndShownOnlyWhenSet() {
    var apps = mock(AppRepository.class);
    var audit = mock(AuditLogService.class);
    var controller = new AppBrandingController(apps, mock(ClientRepository.class), audit, mock(es.construk.authserver.service.MachineBrandService.class));
    var app = new App();
    app.setCode("A1");
    when(apps.findByCode("A1")).thenReturn(Optional.of(app));

    var texts = new java.util.HashMap<String, AppBranding.Texts>();
    texts.put(" EN ", new AppBranding.Texts(" Shop ", "Sign in"));
    texts.put("es", new AppBranding.Texts(" ", ""));
    var saved =
        controller.put(
            "A1", new AppBrandingController.BrandingBody("Tienda", null, "Entra", null, null, texts));
    assertEquals(
        java.util.Map.of("en", java.util.Map.of("title", "Shop", "message", "Sign in")),
        saved.get("texts"),
        "blank languages are dropped and keys normalised");
    assertEquals("Shop", app.getBrandingTitleEn());
    assertNull(app.getBrandingTitleEs());

    // Only supported languages, and the same limits as the shared texts.
    for (var bad :
        java.util.List.of(
            java.util.Map.of("fr", new AppBranding.Texts("x", null)),
            java.util.Map.of("en", new AppBranding.Texts("x".repeat(81), null)),
            java.util.Map.of("en", new AppBranding.Texts(null, "y".repeat(281))),
            java.util.Map.of("es", new AppBranding.Texts("a\u0007b", null))))
      assertThrows(
          ResponseStatusException.class,
          () -> controller.put("A1", new AppBrandingController.BrandingBody("T", null, null, null, null, bad)));
    assertEquals("Shop", app.getBrandingTitleEn(), "a rejected update changes nothing");

    // An entry with no value, or no texts at all, clears them.
    var nullEntry = new java.util.HashMap<String, AppBranding.Texts>();
    nullEntry.put("en", null);
    assertTrue(AppBranding.validateTexts(nullEntry).isEmpty());
    assertTrue(AppBranding.validateTexts(null).isEmpty());
    var kept = controller.put("A1", new AppBrandingController.BrandingBody("Tienda", null, null, null));
    assertEquals("Shop", app.getBrandingTitleEn(), "a caller that does not know texts leaves them");
    assertTrue(kept.containsKey("texts"));
    var cleared =
        controller.put(
            "A1", new AppBrandingController.BrandingBody("Tienda", null, null, null, null, java.util.Map.of()));
    assertFalse(cleared.containsKey("texts"));
    assertNull(app.getBrandingTitleEn());

    // Spanish only message.
    controller.put(
        "A1",
        new AppBrandingController.BrandingBody(
            null, null, null, null, null, java.util.Map.of("es", new AppBranding.Texts(null, "Hola"))));
    assertEquals(java.util.Map.of("es", java.util.Map.of("message", "Hola")), controller.get("A1").get("texts"));
  }

  @Test
  void paletteAndFooterAreValidatedStoredAndShownOnlyWhenSet() {
    var apps = mock(AppRepository.class);
    var controller = new AppBrandingController(apps, mock(ClientRepository.class), mock(AuditLogService.class), mock(es.construk.authserver.service.MachineBrandService.class));
    var app = new App();
    app.setCode("A1");
    when(apps.findByCode("A1")).thenReturn(Optional.of(app));

    var palette = new java.util.HashMap<String, java.util.Map<String, String>>();
    palette.put("light", java.util.Map.of("background", "#FAF8F3", "band", "#2b230d", "link", " "));
    palette.put("dark", java.util.Map.of("accent", ""));
    var saved =
        controller.put(
            "A1",
            new AppBrandingController.BrandingBody(
                "Acme", null, null, null, null, null, palette, " © 2026 Acme "));
    assertEquals(
        java.util.Map.of("light", java.util.Map.of("background", "#faf8f3", "band", "#2b230d")),
        saved.get("palette"),
        "colours are normalised, blank ones and empty themes dropped");
    assertEquals("© 2026 Acme", saved.get("footer"));
    assertEquals(saved, controller.get("A1"));

    // Closed lists of themes and keys, #rrggbb values, footer like a title.
    for (var bad :
        java.util.List.of(
            java.util.Map.of("sepia", java.util.Map.of("accent", "#000000")),
            java.util.Map.of("light", java.util.Map.of("text", "#000000")),
            java.util.Map.of("light", java.util.Map.of("accent", "red")),
            java.util.Map.of("dark", java.util.Map.of("accent", "url(x)"))))
      assertThrows(
          ResponseStatusException.class,
          () -> controller.put("A1", new AppBrandingController.BrandingBody("Acme", null, null, null, null, null, bad, null)));
    assertThrows(
        ResponseStatusException.class,
        () -> controller.put("A1", new AppBrandingController.BrandingBody("Acme", null, null, null, null, null, null, "x".repeat(81))));
    assertThrows(
        ResponseStatusException.class,
        () -> controller.put("A1", new AppBrandingController.BrandingBody("Acme", null, null, null, null, null, null, "a\nb")));
    assertEquals("© 2026 Acme", app.getBrandingFooter(), "a rejected update changes nothing");

    // An older caller leaves them; {} and "" clear them; a null theme is ignored.
    var kept = controller.put("A1", new AppBrandingController.BrandingBody("Acme", null, null, null));
    assertTrue(kept.containsKey("palette"));
    assertTrue(kept.containsKey("footer"));
    var nullTheme = new java.util.HashMap<String, java.util.Map<String, String>>();
    nullTheme.put("dark", null);
    assertTrue(AppBranding.validatePalette(nullTheme).isEmpty());
    assertTrue(AppBranding.validatePalette(null).isEmpty());
    var cleared =
        controller.put(
            "A1", new AppBrandingController.BrandingBody("Acme", null, null, null, null, null, java.util.Map.of(), ""));
    assertFalse(cleared.containsKey("palette"));
    assertFalse(cleared.containsKey("footer"));
    assertNull(app.getBrandingPalette());

    // Whatever else the column holds is never shown.
    app.setBrandingPalette("not json");
    assertTrue(AppBranding.palette(app).isEmpty());
    app.setBrandingPalette("{\"light\":{\"accent\":\"javascript:x\"}}");
    assertTrue(AppBranding.palette(app).isEmpty());
  }
}
