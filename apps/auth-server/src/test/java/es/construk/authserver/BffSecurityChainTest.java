package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;

/** BFF-02 step 1: the BFF has its own chain and leaves the OP routes as they were. */
class BffSecurityChainTest extends SecurityFlowTestSupport {

  @Test
  void bffRoutesUseTheirOwnStatelessChainInsteadOfTheOpLogin() throws Exception {
    var result =
        mvc.perform(get("/bff/portal-admin/session"))
            .andExpect(status().isNotFound())
            .andExpect(header().doesNotExist("Location"))
            .andReturn();
    assertNull(result.getRequest().getSession(false), "no Spring session for the BFF");
    assertTrue(result.getResponse().getHeaders("Set-Cookie").isEmpty(), "no OP cookies");
    mvc.perform(post("/bff/portal-admin/logout")).andExpect(status().isNotFound());
  }

  @Test
  void opRoutesKeepTheirChains() throws Exception {
    mvc.perform(get("/password.html"))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/login.html"));
    mvc.perform(get("/bff-other")).andExpect(status().is3xxRedirection());
    mvc.perform(get("/admin/apps")).andExpect(status().isUnauthorized());
    mvc.perform(get("/.well-known/openid-configuration")).andExpect(status().isOk());
  }
}
