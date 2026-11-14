package es.construk.authserver;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;

/** Without a client secret the BFF stays off: its routes answer 404. */
class BffDisabledRoutesTest extends SecurityFlowTestSupport {
  @Test
  void disabledBffHasNoRoutes() throws Exception {
    mvc.perform(get("/bff/portal-admin/login")).andExpect(status().isNotFound());
    mvc.perform(get("/bff/portal-admin/callback")).andExpect(status().isNotFound());
    mvc.perform(get("/bff/portal-admin/api/apps")).andExpect(status().isNotFound());
  }
}
