package es.construk.authserver.web;

import es.construk.authserver.exception.UnknownClientException;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.security.SecurityPolicyService;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.nio.charset.StandardCharsets;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@RequiredArgsConstructor
@Slf4j
public class LoginLockCheckFilter extends OncePerRequestFilter {
  private final AccountSecurityService accSec;
  private final SecurityPolicyService policySvc;
  private final UserRepository userRepository;
  private final ClientRepository clientRepository;

  @Override
  protected boolean shouldNotFilter(HttpServletRequest req) {
    return !("/login".equals(req.getServletPath()) && "POST".equalsIgnoreCase(req.getMethod()));
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws java.io.IOException, ServletException {
    var flow = PreAuthContext.get(req);
    String[] usernames = req.getParameterValues("username");
    String[] passwords = req.getParameterValues("password");
    if (flow == null
        || usernames == null
        || usernames.length != 1
        || usernames[0] == null
        || usernames[0].isBlank()
        || usernames[0].length() > 255) {
      LoginResponses.failure(req, res, flow, "session");
      return;
    }
    if (passwords == null || passwords.length != 1 || passwords[0] == null) {
      LoginResponses.failure(req, res, flow, "session");
      return;
    }
    try {
      if (!clientRepository.existsById(flow.getClientId())) {
        PreAuthContext.complete(req.getSession(false), flow);
        LoginResponses.failure(req, res, null, "session");
        return;
      }
      var user = userRepository.findByUsername(AuthHandlers.username(req));
      if (user.isPresent()) {
        String userId = user.get().getUserId();
        boolean passwordAllowed = accSec.isPwdAllowed(userId, flow.getClientId());
        boolean mfaAllowed = accSec.isMfaAllowed(userId, flow.getClientId());
        if (!passwordAllowed || !mfaAllowed) {
          var policy = policySvc.forClient(flow.getClientId());
          String contact = policy.contactEmail() == null ? "" : policy.contactEmail();
          res.sendRedirect(
              req.getContextPath()
                  + flow.page("login.html")
                  + "&locked="
                  + (passwordAllowed ? "mfa" : "pwd")
                  + (accSec.globallyLocked(userId, passwordAllowed) ? "&scope=all" : "")
                  + "&contact="
                  + java.net.URLEncoder.encode(contact, StandardCharsets.UTF_8));
          return;
        }
      }
    } catch (UnknownClientException e) {
      PreAuthContext.complete(req.getSession(false), flow);
      LoginResponses.failure(req, res, null, "session");
      return;
    } catch (DataAccessException e) {
      log.warn("Login security checks unavailable ({})", e.getClass().getSimpleName());
      LoginResponses.unavailable(res);
      return;
    }
    chain.doFilter(req, res);
  }
}
