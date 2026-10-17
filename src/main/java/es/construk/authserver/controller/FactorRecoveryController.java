package es.construk.authserver.controller;

import es.construk.authserver.data.response.CoordinateCardGenerateResponse;
import es.construk.authserver.service.FactorRecoveryService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
public class FactorRecoveryController {
  private final FactorRecoveryService recovery;
  private static final String OWNER = "#userId == authentication.principal.attributes['sub']";

  public record Request(
      @NotBlank @Size(max = 120) String evidenceReference,
      @Size(max = 254) String replacementEmail) {}

  public record Approval(@NotBlank @Size(max = 36) String requestId) {}

  @GetMapping("/user/{userId}/factor-recovery")
  @PreAuthorize(OWNER)
  public FactorRecoveryService.Status status(@PathVariable String userId) {
    return recovery.status(userId);
  }

  @PostMapping(path = "/user/{userId}/factor-recovery/codes", consumes = "application/json")
  @PreAuthorize(OWNER)
  public FactorRecoveryService.Issued codes(@PathVariable String userId) {
    return recovery.generate(userId);
  }

  @PostMapping(
      path = "/user/{userId}/factor-recovery/coordinate-card",
      consumes = "application/json")
  @PreAuthorize(OWNER)
  public CoordinateCardGenerateResponse replace(@PathVariable String userId) {
    return recovery.replaceOwnCard(userId);
  }

  @PostMapping(
      path = "/superadmin/users/{userId}/factor-recovery/request",
      consumes = "application/json")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public FactorRecoveryService.Approval request(
      @PathVariable String userId, @Valid @RequestBody Request request) {
    return recovery.request(userId, request.evidenceReference(), request.replacementEmail());
  }

  @GetMapping("/superadmin/users/{userId}/factor-recovery/request")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public FactorRecoveryService.Approval pending(@PathVariable String userId) {
    return recovery.pending(userId);
  }

  @PostMapping(
      path = "/superadmin/users/{userId}/factor-recovery/approve",
      consumes = "application/json")
  @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
  public FactorRecoveryService.Replacement approve(
      @PathVariable String userId, @Valid @RequestBody Approval approval) {
    return recovery.approve(userId, approval.requestId());
  }
}
