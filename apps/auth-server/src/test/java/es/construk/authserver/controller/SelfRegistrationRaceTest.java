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

/** P2.18: two confirmations racing for one username answer 422 «username», never 500. */
class SelfRegistrationRaceTest {
  @Test
  void aUsernameTakenByAConcurrentConfirmationIsAUsernameError() {
    var service = mock(SelfRegistrationService.class);
    when(service.confirmBudget(any())).thenReturn(new RateLimitStore.Decision(true, 0));
    when(service.register(any(), any(), any(), any()))
        .thenThrow(new DataIntegrityViolationException("uk_username"));
    var controller =
        new SelfRegistrationController(
            service, mock(ClientRepository.class), mock(UserDetailsService.class));
    var response =
        controller.confirm(
            "c", "taken", "p", "p", new MockHttpServletRequest(), new MockHttpServletResponse());
    assertEquals(422, response.getStatusCode().value());
    assertEquals("username", response.getBody().get("outcome"));
  }
}
