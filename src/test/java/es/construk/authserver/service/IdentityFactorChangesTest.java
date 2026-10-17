package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import es.construk.authserver.jpa.entity.User;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class IdentityFactorChangesTest {
  @Test
  void noChangeIsAllowedButEditingCannotEnrollOrRemoveFactors() {
    var u = new User();
    IdentityFactorChanges.requireUnchanged(u, null, null);
    IdentityFactorChanges.requireUnchanged(u, false, null);
    assertThrows(
        ResponseStatusException.class, () -> IdentityFactorChanges.requireUnchanged(u, true, null));
    assertThrows(
        ResponseStatusException.class,
        () -> IdentityFactorChanges.requireUnchanged(u, null, "EMAIL_CODE"));
    u.setRequireMfa(true);
    u.setMfaMethod("COORDINATE_CARD");
    IdentityFactorChanges.requireUnchanged(u, true, "COORDINATE_CARD");
    assertThrows(
        ResponseStatusException.class,
        () -> IdentityFactorChanges.requireUnchanged(u, false, null));
    assertThrows(
        ResponseStatusException.class,
        () -> IdentityFactorChanges.requireUnchanged(u, null, "EMAIL_CODE"));
    u.setRequireMfa(false);
    assertThrows(
        ResponseStatusException.class,
        () -> IdentityFactorChanges.requireUnchanged(u, false, null));
  }
}
