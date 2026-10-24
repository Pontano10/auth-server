package es.construk.authserver.controller;

import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequiredArgsConstructor
public class UserInfoController {

  @GetMapping("/userinfo")
  public Map<String, Object> userinfo(Authentication auth) {
    if (auth == null || !(auth.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal)) {
      throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }
    return principal.getAttributes();
  }

  @PostMapping("/userinfo")
  public Map<String, Object> userinfoPost(Authentication auth) {
    return userinfo(auth);
  }
}
