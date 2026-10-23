package es.construk.authserver.controller;

import es.construk.authserver.data.response.PasswordStrengthPolicyResponse;
import es.construk.authserver.security.PasswordStrengthService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequiredArgsConstructor
public class PasswordPolicyController {
  private final PasswordStrengthService passwordStrengthService;

  @GetMapping({"/password/policy", "/password/recovery/policy"})
  public PasswordStrengthPolicyResponse policy() {
    var pol = passwordStrengthService.currentPolicy();
    return new PasswordStrengthPolicyResponse(
        pol.minLength(),
        pol.maxLength(),
        pol.requireUpper(),
        pol.requireLower(),
        pol.requireDigit(),
        pol.requireSymbol(),
        pol.allowedSymbols());
  }
}
