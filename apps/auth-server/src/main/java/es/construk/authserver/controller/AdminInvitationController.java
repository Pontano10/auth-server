package es.construk.authserver.controller;

import es.construk.authserver.service.InvitationService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Invitations to create an account, for administrators of the invited role's app. */
@RestController
@RequestMapping("/admin/invitations")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminInvitationController {
  public record InvitationRequest(String email, String appCode, String roleName, String username, String displayName) {}

  private final InvitationService invitations;

  @GetMapping
  public List<InvitationService.Summary> pending() {
    return invitations.pending();
  }

  @PostMapping
  public InvitationService.Summary invite(@RequestBody InvitationRequest request) {
    return invitations.invite(request.email(), request.appCode(), request.roleName(), request.username(), request.displayName());
  }

  @DeleteMapping("/{id}")
  public void revoke(@PathVariable String id) {
    invitations.revoke(id);
  }
}
