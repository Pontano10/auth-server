package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** RFC 9449 §7.2: only an `Authorization: DPoP` request may carry a bound token. */
class OpaqueTokenDpopSchemeTest {
  @AfterEach
  void reset() {
    RequestContextHolder.resetRequestAttributes();
  }

  void header(String value) {
    var request = new MockHttpServletRequest();
    if (value != null) request.addHeader("Authorization", value);
    RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
  }

  @Test
  void detectsTheDpopSchemeOnlyInsideARequest() {
    assertFalse(OpaqueTokenIntrospectorCustom.presentedWithDPoP());
    header(null);
    assertFalse(OpaqueTokenIntrospectorCustom.presentedWithDPoP());
    header("Bearer abc");
    assertFalse(OpaqueTokenIntrospectorCustom.presentedWithDPoP());
    header("dpop abc");
    assertTrue(OpaqueTokenIntrospectorCustom.presentedWithDPoP());
  }
}
