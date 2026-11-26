package es.construk.authserver.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.SelfRegistrationService;
import es.construk.authserver.web.RateLimitStore;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.userdetails.UserDetailsService;

/** P2.18: two confirmations racing for one username (or e-mail) answer 422, never 500. */
class SelfRegistrationRaceTest {
  @Test
  void aUsernameTakenByAConcurrentConfirmationIsAUsernameError() {
    var service = mock(SelfRegistrationService.class);
    when(service.confirmBudget(any())).thenReturn(new RateLimitStore.Decision(true, 0));
    when(service.register(any(), any(), any(), any()))
        .thenThrow(new DataIntegrityViolationException("uk_username"));
    var response =
        controller(service).confirm(
            "c", "taken", "p", "p", new MockHttpServletRequest(), new MockHttpServletResponse());
    assertEquals(422, response.getStatusCode().value());
    assertEquals("username", response.getBody().get("outcome"));
  }

  @Test
  void anEmailTakenByAConcurrentConfirmationIsNotReportedAsAUsernameError() {
    var service = mock(SelfRegistrationService.class);
    when(service.confirmBudget(any())).thenReturn(new RateLimitStore.Decision(true, 0));
    when(service.register(any(), any(), any(), any()))
        .thenThrow(
            new DataIntegrityViolationException(
                "x", new RuntimeException("duplicate key value violates unique constraint \"ux_user_email\"")));
    var response =
        controller(service).confirm(
            "c", "free", "p", "p", new MockHttpServletRequest(), new MockHttpServletResponse());
    assertEquals(422, response.getStatusCode().value());
    assertEquals("credential", response.getBody().get("outcome"));
  }

  private static SelfRegistrationController controller(SelfRegistrationService service) {
    return new SelfRegistrationController(
        service,
        mock(ClientRepository.class),
        mock(UserDetailsService.class),
        mock(es.construk.authserver.security.AccountSecurityService.class),
        new org.springframework.mock.env.MockEnvironment());
  }
}
