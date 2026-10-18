package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.*;
import es.construk.authserver.web.AuthenticationEvidence;
import java.util.List;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.server.ResponseStatusException;

class PasskeyControllerTest {
  final PasskeyService service = mock(PasskeyService.class);
  final OpSessionManager sessions = mock(OpSessionManager.class);
  final AccountSecurityService accounts = mock(AccountSecurityService.class);
  final PasskeyController controller = new PasskeyController(service, sessions, accounts);
  MockHttpServletRequest request;

  @BeforeEach
  void setup() {
    request = new MockHttpServletRequest();
    var browser = request.getSession();
    var u = new User();
    u.setUserId("user");
    u.setUsername("test");
    u.setPasswordHash("hash");
    var principal = new SecurityUser(u, List.of());
    SecurityContextHolder.getContext()
        .setAuthentication(new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    AuthenticationEvidence.password(browser, 0, "client");
    when(accounts.isPwdAllowed("user", "client")).thenReturn(true);
    when(accounts.isMfaAllowed("user", "client")).thenReturn(true);
    when(sessions.current(eq(browser), eq("user"), any())).thenReturn("op");
  }

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "no-session",
        "invalidated",
        "no-auth",
        "unauthenticated",
        "foreign-principal",
        "no-evidence",
        "no-client",
        "password-lock",
        "mfa-lock",
        "expired-password",
        "revoked-op",
        "no-transaction",
        "wrong-transaction"
      })
  void enrollmentNeverBypassesBrowserAndPasswordGates(String variant) {
    switch (variant) {
      case "no-session" -> request = new MockHttpServletRequest();
      case "invalidated" -> {
        var browser = mock(jakarta.servlet.http.HttpSession.class);
        when(browser.getCreationTime()).thenThrow(new IllegalStateException());
        request.setSession(browser);
      }
      case "no-auth" -> SecurityContextHolder.clearContext();
      case "unauthenticated" ->
          SecurityContextHolder.getContext()
              .setAuthentication(new UsernamePasswordAuthenticationToken("x", null));
      case "foreign-principal" ->
          SecurityContextHolder.getContext()
              .setAuthentication(new UsernamePasswordAuthenticationToken("x", null, List.of()));
      case "no-evidence" -> AuthenticationEvidence.clear(request.getSession());
      case "no-client" -> AuthenticationEvidence.password(request.getSession(), 0);
      case "password-lock" -> when(accounts.isPwdAllowed("user", "client")).thenReturn(false);
      case "mfa-lock" -> when(accounts.isMfaAllowed("user", "client")).thenReturn(false);
      case "expired-password" ->
          doThrow(new es.construk.authserver.exception.PasswordExpiredException())
              .when(accounts)
              .enforcePasswordAgeOrThrow("user", "client");
      case "revoked-op" -> when(sessions.current(any(), any(), any())).thenReturn(null);
      case "wrong-transaction" -> request.setParameter("transaction_id", "invalid");
    }
    assertThrows(
        ResponseStatusException.class,
        () -> {
          if (variant.equals("no-transaction")) controller.authenticationOptions(request);
          else
            controller.registerOptions(
                new PasskeyController.RegistrationOptions("Key", true), request);
        });
    verifyNoInteractions(service);
  }

  @Test
  void failedRegistrationKeepsAuthenticationButSuccessfulChangesClearIt() {
    var body = new PasskeyController.Verification("00000000-0000-0000-0000-000000000000", "{}");
    assertEquals(400, controller.register(body, request).getStatusCode().value());
    assertNotNull(AuthenticationEvidence.get(request.getSession()));
    when(service.finishRegistration(any(), any(), any())).thenReturn(true);
    assertEquals(200, controller.register(body, request).getStatusCode().value());
    assertNull(AuthenticationEvidence.get(request.getSession()));
    assertNull(SecurityContextHolder.getContext().getAuthentication());
  }

  @Test
  void managementProofChangesEvidenceOnlyAfterVerification() {
    var body = new PasskeyController.Verification("00000000-0000-0000-0000-000000000000", "{}");
    controller.managementOptions(request);
    assertEquals(400, controller.managementVerify(body, request).getStatusCode().value());
    assertNull(AuthenticationEvidence.get(request.getSession()).factorProof());
    var proof =
        new es.construk.authserver.jpa.entity.FactorProof(
            "urn:construk:amr:webauthn", java.time.Instant.now(), "key", true, "policy");
    when(service.finishAuthentication(any(), any(), any())).thenReturn(proof);
    assertEquals(200, controller.managementVerify(body, request).getStatusCode().value());
    assertEquals(proof, AuthenticationEvidence.get(request.getSession()).factorProof());
    controller.list(request);
    controller.remove("key", request);
    assertNull(AuthenticationEvidence.get(request.getSession()));
  }
}
