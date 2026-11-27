package es.construk.authserver.controller;

import es.construk.authserver.service.LoginMethodPolicyService;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The sign-in methods the login page of the current transaction offers, the default one first.
 * Without a valid transaction it offers nothing, so it reveals no configuration.
 */
@RestController
@RequiredArgsConstructor
public class LoginMethodsController {
  private final LoginMethodPolicyService loginMethods;

  @GetMapping("/login/methods")
  public ResponseEntity<LoginMethodPolicyService.LoginOffer> methods(HttpServletRequest req) {
    var flow = req.getSession(false) == null ? null : PreAuthContext.get(req);
    var offer =
        flow == null
            ? new LoginMethodPolicyService.LoginOffer(List.of(), null, List.of())
            : loginMethods.offer(flow.getClientId());
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(offer);
  }
}
