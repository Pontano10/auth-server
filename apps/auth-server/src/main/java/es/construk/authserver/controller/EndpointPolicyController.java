package es.construk.authserver.controller;

import es.construk.authserver.data.response.SecurityRuleDto;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.service.EndpointPolicyService;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/audiences")
@RequiredArgsConstructor
public class EndpointPolicyController {

  private final EndpointPolicyService endpointPolicyService;
  private final ClientRepository clientRepository;
  private final AudienceRepository audienceRepository;

  @GetMapping(value = "/{aud}/endpoint-policies", produces = MediaType.APPLICATION_JSON_VALUE)
  @Transactional(readOnly = true)
  public List<SecurityRuleDto> rules(
      @PathVariable String aud, org.springframework.security.core.Authentication authentication) {
    var client =
        clientRepository
            .findById(authentication.getName())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN));
    var audience =
        audienceRepository
            .findByAud(aud)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    if (client.getApp() == null || !client.getApp().getId().equals(audience.getApp().getId())) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    }
    return endpointPolicyService.rulesForAudience(aud);
  }
}
