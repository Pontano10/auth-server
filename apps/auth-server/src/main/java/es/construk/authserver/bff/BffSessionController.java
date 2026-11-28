package es.construk.authserver.bff;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** `GET /bff/portal-admin/session`: who is signed in, never the tokens (ADR 0018). */
@RestController
@RequestMapping(BffPortalAdminProperties.PATH)
public class BffSessionController {
  private final BffPortalAdminProperties properties;
  private final BffSessionStore store;

  public BffSessionController(BffPortalAdminProperties properties, BffSessionStore store) {
    this.properties = properties;
    this.store = store;
  }

  @GetMapping("/session")
  public ResponseEntity<Map<String, Object>> session(
      HttpServletRequest request, HttpServletResponse response) {
    if (!properties.isEnabled()) return ResponseEntity.notFound().build();
    var rawId = BffCookies.read(request, BffCookies.SESSION);
    var session = rawId.flatMap(store::find);
    Map<String, Object> body = new LinkedHashMap<>();
    if (session.isEmpty()) {
      if (rawId.isPresent()) BffCookies.clearSession(response);
      body.put("authenticated", false);
    } else {
      BffSession s = session.get();
      body.put("authenticated", true);
      body.put("sub", s.sub());
      body.put("preferred_username", s.preferredUsername());
      body.put("name", s.name());
      body.put("amr", s.amr());
      body.put("authTime", s.authTime() == null ? null : s.authTime().getEpochSecond());
      body.put("expiresAt", s.expiresAt().getEpochSecond());
      body.put("csrfToken", s.csrfToken());
      body.put("limits", limits(s));
    }
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
  }

  /**
   * Which times this session runs under and where each one comes from (DA-33): the shorter of the
   * portal client's session profile ({@code client_profile}) and the environment cap ({@code
   * environment}). No secrets: only durations.
   */
  private Map<String, Object> limits(BffSession s) {
    long idleCap = properties.getIdleTimeoutSeconds();
    long absoluteCap = properties.getAbsoluteTimeoutSeconds();
    long idle = s.idleSeconds(idleCap);
    long absolute = java.time.Duration.between(s.createdAt(), s.expiresAt()).getSeconds();
    Map<String, Object> limits = new LinkedHashMap<>();
    limits.put("idleSeconds", idle);
    limits.put("idleSource", idle < idleCap ? "client_profile" : "environment");
    limits.put("absoluteSeconds", absolute);
    limits.put("absoluteSource", absolute < absoluteCap ? "client_profile" : "environment");
    limits.put("environmentIdleSeconds", idleCap);
    limits.put("environmentAbsoluteSeconds", absoluteCap);
    return limits;
  }
}
