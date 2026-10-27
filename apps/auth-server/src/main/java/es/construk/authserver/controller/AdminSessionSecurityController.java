package es.construk.authserver.controller;

import es.construk.authserver.data.request.SessionSecurityUpdateRequest;
import es.construk.authserver.data.response.SessionSecurityResponse;
import es.construk.authserver.service.PrivilegedStepUp;
import es.construk.authserver.service.SessionSecurityService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin/superadmin/session-security")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminSessionSecurityController {
  private final SessionSecurityService service;
  private final PrivilegedStepUp stepUp;

  @GetMapping
  public SessionSecurityResponse global() {
    return service.global();
  }

  @PutMapping
  public SessionSecurityResponse updateGlobal(@RequestBody SessionSecurityUpdateRequest request) {
    return stepUp.execute("SESSION_SECURITY_GLOBAL", () -> service.updateGlobal(request));
  }

  @GetMapping("/apps/{appCode}")
  public SessionSecurityResponse app(@PathVariable String appCode) {
    return service.app(appCode);
  }

  @PutMapping("/apps/{appCode}")
  public SessionSecurityResponse updateApp(
      @PathVariable String appCode, @RequestBody SessionSecurityUpdateRequest request) {
    return stepUp.execute("SESSION_SECURITY_APP", () -> service.updateApp(appCode, request));
  }

  @GetMapping("/clients/{clientId}")
  public SessionSecurityResponse client(@PathVariable String clientId) {
    return service.client(clientId);
  }

  @PutMapping("/clients/{clientId}")
  public SessionSecurityResponse updateClient(
      @PathVariable String clientId, @RequestBody SessionSecurityUpdateRequest request) {
    return stepUp.execute("SESSION_SECURITY_CLIENT", () -> service.updateClient(clientId, request));
  }
}
