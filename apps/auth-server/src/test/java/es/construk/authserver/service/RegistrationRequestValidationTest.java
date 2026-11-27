package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import es.construk.authserver.data.request.*;
import jakarta.validation.Validation;
import org.junit.jupiter.api.Test;
import java.util.List;

class RegistrationRequestValidationTest {
  @Test
  void adminUsesNewRulesWhileProvisioningAcceptsLegacyIdentifiersForServiceValidation() {
    try (var factory = Validation.buildDefaultValidatorFactory()) {
      var validator = factory.getValidator();
      for (String name : List.of("ana.prueba", "Ana_123", "a-b", "a".repeat(64))) {
        assertTrue(validator.validate(new AdminUserCreateRequest(null, name, null, false, null, null)).isEmpty());
        assertTrue(validator.validate(new ProvisionUserRequest(null, name, null, false, null, null, null)).isEmpty());
      }
      for (String name : List.of("ab", "Ana Apellidos", "José", "a".repeat(65))) {
        assertFalse(validator.validate(new AdminUserCreateRequest(null, name, null, false, null, null)).isEmpty());
        assertFalse(es.construk.authserver.security.UsernamePolicy.valid(name));
        assertTrue(validator.validate(new ProvisionUserRequest("existing-user", name, null, false, null, null, null)).isEmpty());
      }
      assertFalse(validator.validate(new AdminUserCreateRequest(null, "ana", "bad-email", false, null, null)).isEmpty());
      assertFalse(validator.validate(new AdminUserCreateRequest(null, "ana", null, true, "WEBAUTHN", null)).isEmpty());
      assertEquals(" ana ", new ProvisionUserRequest("existing-user", " ana ", null, null, null, null, null).username());
    }
  }
}
