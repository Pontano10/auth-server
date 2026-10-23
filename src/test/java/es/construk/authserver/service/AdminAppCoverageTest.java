package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;

class AdminAppCoverageTest extends AdminServiceFixture {
  @InjectMocks AdminAppService service;

  ClientCreateRequest request(
      Boolean confidential,
      String secret,
      Boolean pkce,
      Boolean mfa,
      String method,
      Long accessTtl,
      Long idTtl,
      Long refreshTtl,
      List<String> redirects,
      List<String> logout,
      List<String> scopes,
      List<String> grants) {
    return new ClientCreateRequest(
        "new-client",
        secret,
        pkce,
        confidential,
        accessTtl,
        idTtl,
        refreshTtl,
        mfa,
        method,
        redirects,
        logout,
        scopes,
        grants);
  }

  @Test
  void applicationLifecycleAndRoleFilteredListing() {
    assertEquals(
        "NEW", service.createApp(new AppCreateRequest("NEW", " Name ", " description ")).code());
    status(409, () -> service.createApp(new AppCreateRequest("APP", "Name", null)));
    assertNull(service.updateApp("APP", new AppUpdateRequest("Changed", " ")).description());
    assertEquals("APP", service.getApp("APP").code());
    service.deleteApp("APP");
    verify(apps).delete(app);
    status(404, () -> service.getApp("missing"));
    assertTrue(service.listApps().isEmpty());
    when(access.isSuperadmin(any())).thenReturn(true);
    when(apps.findAll()).thenReturn(List.of(app));
    assertEquals(1, service.listApps().size());
    when(access.isSuperadmin(any())).thenReturn(false);
    when(access.isAdmin(any())).thenReturn(true);
    assertTrue(service.listApps().isEmpty());
    when(access.currentUserId(any())).thenReturn("user");
    when(managers.findAppsManagedByUserId("user")).thenReturn(List.of(app));
    assertEquals(1, service.listApps().size());
    assertNull(service.createApp(new AppCreateRequest("ANOTHER", "Name", null)).description());
  }

  @Test
  void publicAndConfidentialClientsRetainOnlyAllowedSettings() {
    for (Boolean confidential : Arrays.asList(null, false, true))
      for (Boolean pkce : Arrays.asList(null, false, true)) {
        var r =
            service.createClient(
                "APP",
                request(
                    confidential,
                    "secret",
                    pkce,
                    false,
                    null,
                    null,
                    null,
                    null,
                    Arrays.asList(null, " ", "https://client.test/cb"),
                    Arrays.asList(null, " ", "https://client.test/logout"),
                    Arrays.asList(null, " ", "openid"),
                    Arrays.asList(null, " ", "authorization_code", "refresh_token")));
        assertEquals(
            !Boolean.TRUE.equals(confidential) || Boolean.TRUE.equals(pkce), r.requirePkce());
        assertEquals(900L, r.accessTokenTtl());
        assertEquals(List.of("openid"), r.scopes());
      }
    assertEquals(
        5L,
        service
            .createClient(
                "APP",
                request(false, null, false, true, "EMAIL_CODE", 5L, 6L, 7L, null, null, null, null))
            .accessTokenTtl());
    when(clients.existsById("new-client")).thenReturn(true);
    status(
        409,
        () ->
            service.createClient(
                "APP",
                request(false, null, true, false, null, null, null, null, null, null, null, null)));
    when(clients.existsById("new-client")).thenReturn(false);
    for (String secret : Arrays.asList(null, " "))
      status(
          400,
          () ->
              service.createClient(
                  "APP",
                  request(
                      true, secret, true, false, null, null, null, null, null, null, null, null)));
  }

  @Test
  void clientCredentialsGrantRequiresConfidentialClientAndIsReturnedByAdminApiModel() {
    var serviceClient =
        service.createClient(
            "APP",
            request(
                true,
                "machine-secret",
                true,
                false,
                null,
                null,
                null,
                null,
                null,
                null,
                List.of("api.read"),
                List.of("client_credentials")));
    assertTrue(serviceClient.confidential());
    assertEquals(List.of("client_credentials"), serviceClient.grantTypes());

    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("api.read"),
                    List.of("client_credentials"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    true,
                    "machine-secret",
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("api.read"),
                    List.of("client_credentials", "client_credentials"))));
  }

  @Test
  void rejectsInvalidRegistrationValues() {
    for (int field = 0; field < 3; field++)
      for (long bad : new long[] {0L, 8_000_000L}) {
        long a = field == 0 ? bad : 10L, i = field == 1 ? bad : 10L, r = field == 2 ? bad : 10L;
        status(
            400,
            () ->
                service.createClient(
                    "APP",
                    request(false, null, true, false, null, a, i, r, null, null, null, null)));
      }
    for (String method : List.of("INVALID", "NONE"))
      status(
          400,
          () ->
              service.createClient(
                  "APP",
                  request(false, null, true, true, method, 10L, 10L, 10L, null, null, null, null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    List.of("javascript:alert(1)"),
                    null,
                    null,
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("http://evil.test"),
                    null,
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("bad scope"),
                    null)));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("password"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    List.of("openid"),
                    List.of("authorization_code"))));
    status(
        400,
        () ->
            service.createClient(
                "APP",
                request(
                    false,
                    null,
                    true,
                    false,
                    null,
                    null,
                    null,
                    null,
                    List.of("https://client.test"),
                    null,
                    List.of("profile"),
                    List.of("authorization_code"))));
  }

  @Test
  void partialClientUpdatesAndDeletion() {
    assertEquals(
        "client",
        service
            .updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null))
            .clientId());
    var changed =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                "new-secret",
                false,
                true,
                20L,
                30L,
                40L,
                true,
                "EMAIL_CODE",
                List.of("https://client.test"),
                List.of("https://client.test/logout"),
                List.of("openid"),
                List.of("authorization_code")));
    assertTrue(changed.confidential());
    assertFalse(changed.requirePkce());
    assertTrue(changed.requireMfa());
    changed =
        service.updateClient(
            "client",
            new ClientUpdateRequest(
                " ", false, false, null, null, null, false, " ", List.of(), List.of(), List.of(),
                List.of()));
    assertFalse(changed.confidential());
    assertTrue(changed.requirePkce());
    assertNull(client.getClientSecretHash());
    status(
        400,
        () ->
            service.updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, true, null, null, null, null, null, null, null, null, null)));
    client.setConfidential(false);
    when(clients.findByApp_Code("APP")).thenReturn(List.of(client));
    assertEquals(1, service.listClients("APP").size());
    assertEquals("APP", service.getClient("client").appCode());
    client.setApp(null);
    assertNull(service.getClient("client").appCode());
    assertNull(
        service
            .updateClient(
                "client",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null))
            .appCode());
    status(404, () -> service.getClient("missing"));
    status(
        404,
        () ->
            service.updateClient(
                "missing",
                new ClientUpdateRequest(
                    null, null, null, null, null, null, null, null, null, null, null, null)));
    status(404, () -> service.deleteClient("missing"));
    when(clients.existsById("client")).thenReturn(true);
    service.deleteClient("client");
    verify(tokens).deleteAllByClientId("client");
    verify(serviceTokens).deleteAllByClientId("client");
    verify(codes).deleteAllByClientId("client");
    verify(consents).deleteAllByClientId("client");
    verify(bindings).deleteByIdClientId("client");
    verify(clients).deleteById("client");
  }
}
