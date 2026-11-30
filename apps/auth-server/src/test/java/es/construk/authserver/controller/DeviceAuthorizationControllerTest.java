package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.DeviceGrant;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.DeviceGrantService;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class DeviceAuthorizationControllerTest {
  final DeviceGrantService devices = mock(DeviceGrantService.class);
  final ClientAuthenticationService auth = mock(ClientAuthenticationService.class);
  final ClientRepository clients = mock(ClientRepository.class);
  MockMvc mvc;
  final DeviceGrant row = new DeviceGrant();

  @BeforeEach
  void setUp() {
    mvc = MockMvcBuilders.standaloneSetup(new DeviceAuthorizationController(devices, auth, clients)).build();
    row.setId("row-1");
    row.setClientId("c1");
    row.setScopes("openid profile");
    row.setRequesterIp("203.0.113.9");
  }

  @Test
  void deviceEndpointAuthenticatesTheClientAndReturnsNoStoreJson() throws Exception {
    var client = new Client();
    when(auth.authenticate(any(), eq("c1"), any(), any(), any())).thenReturn(client);
    when(devices.start(eq(client), eq("openid"), any())).thenReturn(Map.of("device_code", "d"));
    mvc.perform(post("/device_authorization").param("client_id", "c1").param("scope", "openid")
            .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
        .andExpect(jsonPath("$.device_code").value("d"));
  }

  @Test
  void tokenEndpointPollsWithTheDeviceCode() throws Exception {
    when(devices.poll(any(), eq("dc"), eq("c1"), any(), any(), any(), any())).thenReturn(Map.of("access_token", "t"));
    mvc.perform(post("/token").param("grant_type", DeviceGrantService.GRANT).param("device_code", "dc").param("client_id", "c1")
            .contentType("application/x-www-form-urlencoded"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.access_token").value("t"));
  }

  @Test
  void lookupStoresTheRequestInTheSessionOrRejectsTheCode() throws Exception {
    when(devices.pending("GOOD")).thenReturn(Optional.of(row));
    when(devices.pending("BAD")).thenReturn(Optional.empty());
    var session = new MockHttpSession();
    mvc.perform(post("/device/lookup").session(session).param("user_code", "GOOD"))
        .andExpect(redirectedUrl("/device.html?step=confirm"));
    assertEquals("row-1", session.getAttribute(DeviceAuthorizationController.SESSION_ID));
    mvc.perform(post("/device/lookup").session(session).param("user_code", "BAD"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    assertNull(session.getAttribute(DeviceAuthorizationController.SESSION_ID));
    mvc.perform(post("/device/lookup").session(session).param("user_code", "X".repeat(17)))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
  }

  @Test
  void pendingShowsClientAppScopesAndAnApproximateAddress() throws Exception {
    var session = new MockHttpSession();
    mvc.perform(get("/device/pending")).andExpect(status().isNotFound());
    mvc.perform(get("/device/pending").session(session)).andExpect(status().isNotFound());
    session.setAttribute(DeviceAuthorizationController.SESSION_ID, "row-1");
    when(devices.pendingById("row-1")).thenReturn(Optional.of(row));
    var withApp = new Client();
    var app = new App();
    app.setName("Gestión");
    withApp.setApp(app);
    when(clients.findById("c1")).thenReturn(Optional.of(withApp));
    mvc.perform(get("/device/pending").session(session))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.client").value("c1"))
        .andExpect(jsonPath("$.app").value("Gestión"))
        .andExpect(jsonPath("$.ip").value("203.0.113.0/24"))
        .andExpect(jsonPath("$.scopes[1]").value("profile"));
    when(clients.findById("c1")).thenReturn(Optional.empty());
    mvc.perform(get("/device/pending").session(session)).andExpect(jsonPath("$.app").doesNotExist());
  }

  @Test
  void decideAcceptSendsTheBrowserThroughAuthorizeAndDenyEndsIt() throws Exception {
    mvc.perform(post("/device/decide").param("decision", "accept"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    var session = new MockHttpSession();
    mvc.perform(post("/device/decide").session(session).param("decision", "accept"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    session.setAttribute(DeviceAuthorizationController.SESSION_ID, "row-1");
    mvc.perform(post("/device/decide").session(session).param("decision", "accept"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    when(devices.pendingById("row-1")).thenReturn(Optional.of(row));
    when(devices.authorizeUrl(eq("row-1"), anyString())).thenReturn("https://auth.test/authorize?x=1");
    mvc.perform(post("/device/decide").session(session).param("decision", "accept"))
        .andExpect(redirectedUrl("https://auth.test/authorize?x=1"));
    assertNotNull(session.getAttribute(DeviceAuthorizationController.SESSION_STATE));

    session.setAttribute(DeviceAuthorizationController.SESSION_ID, "row-1");
    mvc.perform(post("/device/decide").session(session).param("decision", "deny"))
        .andExpect(redirectedUrl("/device.html?done=denied"));
    verify(devices).deny("row-1");
  }

  @Test
  void callbackOnlyCompletesTheApprovalOfTheBrowserThatStartedIt() throws Exception {
    mvc.perform(get("/device/callback").param("code", "c").param("state", "s"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    var session = new MockHttpSession();
    session.setAttribute(DeviceAuthorizationController.SESSION_ID + ".active", "row-1");
    mvc.perform(get("/device/callback").session(session).param("code", "c").param("state", "s"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));

    session.setAttribute(DeviceAuthorizationController.SESSION_STATE, "s");
    mvc.perform(get("/device/callback").session(session).param("code", "c").param("state", "wrong"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));
    mvc.perform(get("/device/callback").session(session).param("code", "c"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));

    when(devices.approved("row-1", "c")).thenReturn(true);
    mvc.perform(get("/device/callback").session(session).param("code", "c").param("state", "s"))
        .andExpect(redirectedUrl("/device.html?done=approved"));
    assertNull(session.getAttribute(DeviceAuthorizationController.SESSION_STATE), "state is single use");

    session.setAttribute(DeviceAuthorizationController.SESSION_ID + ".active", "row-1");
    session.setAttribute(DeviceAuthorizationController.SESSION_STATE, "s");
    when(devices.approved("row-1", "late")).thenReturn(false);
    mvc.perform(get("/device/callback").session(session).param("code", "late").param("state", "s"))
        .andExpect(redirectedUrl("/device.html?error=invalid"));

    session.setAttribute(DeviceAuthorizationController.SESSION_ID + ".active", "row-1");
    session.setAttribute(DeviceAuthorizationController.SESSION_STATE, "s");
    mvc.perform(get("/device/callback").session(session).param("error", "access_denied").param("state", "s"))
        .andExpect(redirectedUrl("/device.html?done=denied"));
    verify(devices, atLeastOnce()).deny("row-1");

    session.setAttribute(DeviceAuthorizationController.SESSION_ID + ".active", "row-1");
    session.setAttribute(DeviceAuthorizationController.SESSION_STATE, "s");
    mvc.perform(get("/device/callback").session(session).param("state", "s"))
        .andExpect(redirectedUrl("/device.html?done=denied"));
  }

  @Test
  void approximateAddressKeepsOnlyTheNetwork() {
    assertEquals("", DeviceAuthorizationController.approximate(null));
    assertEquals("", DeviceAuthorizationController.approximate(" "));
    assertEquals("", DeviceAuthorizationController.approximate("nonsense"));
    assertEquals("10.1.2.0/24", DeviceAuthorizationController.approximate("10.1.2.3"));
    assertEquals("2001:db8:1:2::/64", DeviceAuthorizationController.approximate("2001:db8:1:2:3:4:5:6"));
    // Compressed notation used to give "2001:db8::1::/64".
    assertEquals("2001:db8:0:0::/64", DeviceAuthorizationController.approximate("2001:db8::1"));
    assertEquals("192.0.2.0/24", DeviceAuthorizationController.approximate("::ffff:192.0.2.7"));
    assertEquals("", DeviceAuthorizationController.approximate("ab:cd"));
    assertEquals("0:0:0:0::/64", DeviceAuthorizationController.approximate("::1"));
  }
}
