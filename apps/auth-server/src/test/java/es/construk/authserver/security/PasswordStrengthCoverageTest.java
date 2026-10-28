package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.GlobalSecurityPolicyEntity;
import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.springframework.web.server.ResponseStatusException;

class PasswordStrengthCoverageTest {
  final GlobalSecurityPolicyRepository repo = mock(GlobalSecurityPolicyRepository.class);
  final PasswordStrengthService service = new PasswordStrengthService(repo);

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(
      strings = {"short", "lowercase123!", "UPPERCASE123!", "WithoutDigits!", "WithoutSymbol123"})
  void rejectsEveryMissingRequirement(String password) {
    assertEquals(
        400,
        assertThrows(ResponseStatusException.class, () -> service.validateOrThrow(password))
            .getStatusCode()
            .value());
  }

  @Test
  void defaultPolicyAndGeneratedPasswordsAreConsistent() {
    assertThrows(ResponseStatusException.class, () -> service.validateOrThrow("a".repeat(129)));
    assertEquals(12, service.currentPolicy().minLength());
    assertDoesNotThrow(() -> service.validateOrThrow("ValidPassword123!"));
    for (int i = 0; i < 30; i++)
      assertDoesNotThrow(() -> service.validateOrThrow(service.generate()));
  }

  @Test
  void configuredRequirementsAndBoundaries() {
    for (int flags = 0; flags < 16; flags++) {
      var p = new GlobalSecurityPolicyEntity();
      p.setPwdMinLength(4);
      p.setPwdMaxLength(8);
      p.setPwdRequireUpper((flags & 1) != 0);
      p.setPwdRequireLower((flags & 2) != 0);
      p.setPwdRequireDigit((flags & 4) != 0);
      p.setPwdRequireSymbol((flags & 8) != 0);
      p.setPwdAllowedSymbols("!");
      when(repo.findById((short) 1)).thenReturn(Optional.of(p));
      String generated = service.generate();
      assertEquals(8, generated.length());
      assertDoesNotThrow(() -> service.validateOrThrow(generated));
      assertDoesNotThrow(() -> service.validateOrThrow("Aa1!"));
    }
    var p = new GlobalSecurityPolicyEntity();
    p.setPwdRequireSymbol(true);
    p.setPwdAllowedSymbols(null);
    when(repo.findById((short) 1)).thenReturn(Optional.of(p));
    assertThrows(ResponseStatusException.class, () -> service.validateOrThrow("ValidPassword123!"));
    assertTrue(service.generate().contains("!"));
    p.setPwdAllowedSymbols("");
    assertThrows(ResponseStatusException.class, () -> service.validateOrThrow("ValidPassword123!"));
    assertTrue(service.generate().contains("!"));
  }

  @Test
  void rejectsBreachedPasswordsOnlyAfterTheOtherRules() {
    var checker = new BreachedPasswordChecker(true, prefix -> null) {
      @Override
      public boolean isBreached(String password) {
        return "Breached-Pass123!".equals(password);
      }
    };
    var strict = new PasswordStrengthService(repo, checker);
    var e =
        assertThrows(ResponseStatusException.class, () -> strict.validateOrThrow("Breached-Pass123!"));
    assertTrue(e.getReason().contains("filtraciones"));
    assertDoesNotThrow(() -> strict.validateOrThrow("Fresh-Pass-4567!"));
  }
}
