package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * ASVS 4.1.4: every route answers a method it does not declare with a refusal (405, or the
 * earlier 400/401/403/404/415 or sign-in redirect of the security filters), never with a handler result or a server error.
 */
class UnsupportedHttpMethodsTest extends SecurityFlowTestSupport {
  private static final List<RequestMethod> PROBES =
      List.of(RequestMethod.GET, RequestMethod.POST, RequestMethod.PUT, RequestMethod.DELETE, RequestMethod.PATCH);
  private static final Set<Integer> REFUSALS = Set.of(400, 401, 403, 404, 405, 415);

  @Autowired
  @Qualifier("requestMappingHandlerMapping")
  RequestMappingHandlerMapping mappings;

  @Test
  void everyRouteRefusesTheMethodsItDoesNotDeclare() throws Exception {
    List<String> wrong = new ArrayList<>();
    int probes = 0;
    int methodNotAllowed = 0;
    for (var info : mappings.getHandlerMethods().keySet()) {
      Set<RequestMethod> declared = info.getMethodsCondition().getMethods();
      if (declared.isEmpty()) continue; // any method: nothing is unsupported
      var unsupported = EnumSet.noneOf(RequestMethod.class);
      for (var m : PROBES) if (!declared.contains(m)) unsupported.add(m);
      for (String pattern : info.getPatternValues()) {
        if (pattern.startsWith("/error")) continue;
        String path = concrete(pattern);
        for (var m : unsupported) {
          // Another mapping may serve the same path with this method.
          if (servedElsewhere(pattern, m)) continue;
          var probe =
              request(HttpMethod.valueOf(m.name()), "/auth-server" + path).contextPath("/auth-server");
          // JSON body so writes get past the content-type guard of the machine APIs.
          if (m != RequestMethod.GET) probe.contentType(MediaType.APPLICATION_JSON).content("{}");
          var response = mvc.perform(probe).andReturn().getResponse();
          int status = response.getStatus();
          probes++;
          if (status == 405) methodNotAllowed++;
          if (!refused(status, response.getHeader("Location")))
            wrong.add(m + " " + pattern + " -> " + status + " " + response.getHeader("Location"));
        }
      }
    }
    assertTrue(wrong.isEmpty(), "Unsupported methods that were not refused: " + wrong);
    assertTrue(probes > 50, "too few routes probed: " + probes);
    assertTrue(methodNotAllowed > 0, "no route answered 405");
  }

  /** A refusal, or the security filters sending an anonymous browser to sign in first. */
  private static boolean refused(int status, String location) {
    if (REFUSALS.contains(status)) return true;
    return status == 302 && location != null && location.contains("/login");
  }

  private boolean servedElsewhere(String pattern, RequestMethod method) {
    for (var other : mappings.getHandlerMethods().keySet()) {
      if (!other.getPatternValues().contains(pattern)) continue;
      var methods = other.getMethodsCondition().getMethods();
      if (methods.isEmpty() || methods.contains(method)) return true;
    }
    return false;
  }

  /** Path variables and wildcards replaced by a harmless value. */
  private static String concrete(String pattern) {
    return pattern
        .replaceAll("\\{\\*[^}]+}", "x")
        .replaceAll("\\{[^}:]+:[^}]+}", "x")
        .replaceAll("\\{[^}]+}", "x")
        .replace("/**", "/x")
        .replace("*", "x");
  }
}
