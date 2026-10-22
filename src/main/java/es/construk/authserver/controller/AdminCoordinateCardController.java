package es.construk.authserver.controller;

import es.construk.authserver.data.request.CoordinateCardGenerateRequest;
import es.construk.authserver.data.request.CoordinateCardPolicyUpdateRequest;
import es.construk.authserver.data.response.CoordinateCardGenerateResponse;
import es.construk.authserver.data.response.CoordinateCardPolicyResponse;
import es.construk.authserver.data.response.CoordinateCardStatusResponse;
import es.construk.authserver.service.AdminCoordinateCardService;
import es.construk.authserver.service.AppManagementAccessService;
import es.construk.authserver.service.CoordinateCardPolicyService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminCoordinateCardController {

  private final AdminCoordinateCardService adminCoordinateCardService;

  private final es.construk.authserver.service.PrivilegedStepUp stepUp;
  private final AppManagementAccessService accessService;
  private final CoordinateCardPolicyService policyService;

  @GetMapping("/superadmin/users/{userId}/coordinate-card/status")
  public CoordinateCardStatusResponse status(@PathVariable String userId) {
    return adminCoordinateCardService.status(userId);
  }

  @PostMapping("/superadmin/users/{userId}/coordinate-card")
  public CoordinateCardGenerateResponse generateOrRotate(
      @PathVariable String userId,
      @RequestBody(required = false) CoordinateCardGenerateRequest request,
      Authentication auth) {
    return stepUp.execute(
        "COORDINATE_CARD_ISSUE",
        () -> {
          boolean revoke = request != null && request.revokeSessions();
          String actor = accessService.currentUserId(auth);
          return adminCoordinateCardService.generateInitial(userId, revoke, actor);
        });
  }

  @GetMapping("/superadmin/coordinate-card/policy")
  public CoordinateCardPolicyResponse policy() {
    var p = policyService.policy();
    return new CoordinateCardPolicyResponse(
        p.getRows(),
        p.getCols(),
        p.getRowLabels(),
        p.getColStart(),
        p.getValueLength(),
        p.getAlphabet(),
        p.getUpdatedAt());
  }

  @PutMapping("/superadmin/coordinate-card/policy")
  public CoordinateCardPolicyResponse updatePolicy(
      @Valid @RequestBody CoordinateCardPolicyUpdateRequest request) {
    return stepUp.execute(
        "COORDINATE_CARD_POLICY",
        () -> {
          var p = policyService.update(request);
          return new CoordinateCardPolicyResponse(
              p.getRows(),
              p.getCols(),
              p.getRowLabels(),
              p.getColStart(),
              p.getValueLength(),
              p.getAlphabet(),
              p.getUpdatedAt());
        });
  }
}
