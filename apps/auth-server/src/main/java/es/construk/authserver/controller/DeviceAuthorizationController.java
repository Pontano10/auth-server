package es.construk.authserver.controller;

import es.construk.authserver.jpa.entity.DeviceGrant;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.ops.AuthMetrics;
import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.DeviceGrantService;
import es.construk.authserver.util.OAuthParameters;
import jakarta.servlet.http.HttpServletRequest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

/** P2.7, RFC 8628: device endpoint plus the browser pages where a person approves the request. */
@Controller
@RequiredArgsConstructor
public class DeviceAuthorizationController {
  static final String SESSION_ID = "device.pending.id";
  static final String SESSION_STATE = "device.pending.state";
  private static final SecureRandom RANDOM = new SecureRandom();

  private final DeviceGrantService devices;
  private final ClientAuthenticationService clientAuthentication;
  private final ClientRepository clients;

  @PostMapping(
      value = "/device_authorization",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  @ResponseBody
  public ResponseEntity<Map<String, Object>> authorize(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request) {
    Map<String, String[]> p = request.getParameterMap();
    var client =
        clientAuthentication.authenticate(
            authorization,
            OAuthParameters.single(p, "client_id"),
            OAuthParameters.single(p, "client_secret"),
            OAuthParameters.single(p, "client_assertion_type"),
            OAuthParameters.single(p, "client_assertion"));
    var body = devices.start(client, OAuthParameters.single(p, "scope"), request.getRemoteAddr());
    AuthMetrics.tokenIssued("device_authorization");
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
  }

  /** The device polls with its device_code (RFC 8628 section 3.4). */
  @PostMapping(
      value = "/token",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE,
      params = "grant_type=" + DeviceGrantService.GRANT)
  @ResponseBody
  public ResponseEntity<Map<String, Object>> token(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request) {
    Map<String, String[]> p = request.getParameterMap();
    var body =
        devices.poll(
            authorization,
            OAuthParameters.single(p, "device_code"),
            OAuthParameters.single(p, "client_id"),
            OAuthParameters.single(p, "client_secret"),
            OAuthParameters.single(p, "client_assertion_type"),
            OAuthParameters.single(p, "client_assertion"),
            es.construk.authserver.service.DpopProofService.Proofs.of(request));
    AuthMetrics.tokenIssued("device_code");
    return ResponseEntity.ok(body);
  }

  /** The person typed the code shown on the device. */
  @PostMapping("/device/lookup")
  public String lookup(@RequestParam("user_code") String userCode, HttpServletRequest request) {
    var session = request.getSession();
    session.removeAttribute(SESSION_ID);
    if (userCode.length() > 16) return "redirect:/device.html?error=invalid";
    var row = devices.pending(userCode);
    if (row.isEmpty()) return "redirect:/device.html?error=invalid";
    session.setAttribute(SESSION_ID, row.get().getId());
    return "redirect:/device.html?step=confirm";
  }

  /** What the confirmation page shows: who is asking, for what, and from where. */
  @GetMapping(value = "/device/pending", produces = MediaType.APPLICATION_JSON_VALUE)
  @ResponseBody
  public ResponseEntity<Map<String, Object>> pending(HttpServletRequest request) {
    var session = request.getSession(false);
    var row =
        session == null
            ? java.util.Optional.<DeviceGrant>empty()
            : devices.pendingById((String) session.getAttribute(SESSION_ID));
    if (row.isEmpty()) return ResponseEntity.status(404).build();
    var d = row.get();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("client", d.getClientId());
    clients.findById(d.getClientId()).map(c -> c.getApp()).ifPresent(a -> body.put("app", a.getName()));
    body.put("scopes", java.util.List.of(d.getScopes().split(" ")));
    body.put("ip", approximate(d.getRequesterIp()));
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
  }

  @PostMapping("/device/decide")
  public String decide(@RequestParam("decision") String decision, HttpServletRequest request) {
    var session = request.getSession(false);
    String id = session == null ? null : (String) session.getAttribute(SESSION_ID);
    if (id == null || devices.pendingById(id).isEmpty()) return "redirect:/device.html?error=invalid";
    session.removeAttribute(SESSION_ID);
    if (!"accept".equals(decision)) {
      devices.deny(id);
      return "redirect:/device.html?done=denied";
    }
    byte[] bytes = new byte[24];
    RANDOM.nextBytes(bytes);
    String state = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    session.setAttribute(SESSION_ID + ".active", id);
    session.setAttribute(SESSION_STATE, state);
    return "redirect:" + devices.authorizeUrl(id, state);
  }

  /** /authorize finished: only the browser that started this approval may complete it. */
  @GetMapping("/device/callback")
  public String callback(
      @RequestParam(value = "code", required = false) String code,
      @RequestParam(value = "state", required = false) String state,
      @RequestParam(value = "error", required = false) String error,
      HttpServletRequest request) {
    var session = request.getSession(false);
    String id = session == null ? null : (String) session.getAttribute(SESSION_ID + ".active");
    String expected = session == null ? null : (String) session.getAttribute(SESSION_STATE);
    if (id == null || expected == null || !java.security.MessageDigest.isEqual(
        expected.getBytes(java.nio.charset.StandardCharsets.UTF_8),
        String.valueOf(state).getBytes(java.nio.charset.StandardCharsets.UTF_8)))
      return "redirect:/device.html?error=invalid";
    session.removeAttribute(SESSION_ID + ".active");
    session.removeAttribute(SESSION_STATE);
    if (error != null || code == null) {
      devices.deny(id);
      return "redirect:/device.html?done=denied";
    }
    return devices.approved(id, code)
        ? "redirect:/device.html?done=approved"
        : "redirect:/device.html?error=invalid";
  }

  /** The /24 of an IPv4 address (or the first 4 groups of IPv6): enough to recognise the place. */
  static String approximate(String ip) {
    if (ip == null || ip.isBlank()) return "";
    if (ip.contains(":")) {
      String[] groups = ip.split(":");
      return String.join(":", java.util.Arrays.copyOf(groups, Math.min(4, groups.length))) + "::/64";
    }
    int dot = ip.lastIndexOf('.');
    return dot < 0 ? "" : ip.substring(0, dot) + ".0/24";
  }
}
