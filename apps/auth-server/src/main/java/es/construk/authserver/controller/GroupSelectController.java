package es.construk.authserver.controller;

import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.service.AuditLogService;
import es.construk.authserver.service.GroupSelection;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;

/**
 * Multigrupo (P2.22): when a client in mode {@code CHOOSE} signs in a person with several groups
 * and the request names none, the person picks the group to work with. Only the person's own
 * enabled groups are offered and accepted; the choice lives in the sign-in transaction.
 */
@Controller
@RequiredArgsConstructor
public class GroupSelectController {
  private final GroupSelection groupSelection;
  private final AuditLogService audit;

  @GetMapping("/group-select")
  public String page(HttpServletRequest req) {
    var ctx = PreAuthContext.authenticated(req);
    if (ctx == null) return "redirect:/login.html";
    return "forward:/group-select.html";
  }

  /** The groups on offer: code and visible name, nothing else. */
  @GetMapping("/group-select/options")
  @ResponseBody
  public Map<String, Object> options(HttpServletRequest req) {
    var ctx = PreAuthContext.authenticated(req);
    if (ctx == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    List<Map<String, String>> groups =
        groupSelection.activeGroups(ctx.getUserId()).stream()
            .map(g -> Map.of("slug", g.getSlug(), "name", g.getName()))
            .toList();
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("groups", groups);
    out.put("current", ctx.getChosenGroup());
    return out;
  }

  @PostMapping("/group-select/choose")
  public String choose(
      @RequestParam(value = "group", required = false) String group,
      @RequestParam(value = "decision", required = false) String decision,
      HttpServletRequest req) {
    var session = req.getSession(false);
    if (session == null) return "redirect:/login.html?error=session";
    synchronized (session) {
      var ctx = PreAuthContext.authenticated(req);
      if (ctx == null) return "redirect:/login.html?error=session";
      var r = ctx.getReq();
      if ("cancel".equals(decision)) {
        PreAuthContext.complete(session, ctx);
        throw new OAuthRedirectException("access_denied", r.getRedirectUri(), r.getState());
      }
      if (group == null
          || !GroupSelection.SLUG.matcher(group).matches()
          || !groupSelection.isActiveMember(ctx.getUserId(), group))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_group");
      ctx.chooseGroup(group);
      audit.record("CHOOSE_ACTIVE_GROUP", "USER", ctx.getUserId(), null, "client=" + r.getClientId() + " group=" + group);
      return "redirect:" + ctx.continuation();
    }
  }
}
