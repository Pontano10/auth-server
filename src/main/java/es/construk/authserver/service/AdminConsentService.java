package es.construk.authserver.service;

import es.construk.authserver.data.response.ConsentResponse;
import es.construk.authserver.jpa.repository.ConsentRepository;
import java.util.Arrays;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AdminConsentService {

  private final ConsentRepository consentRepository;
  private final AuthorizationRevocationService revocations;

  @Transactional(readOnly = true)
  public List<ConsentResponse> listConsents(String userId) {
    return consentRepository.findByUserUserId(userId).stream()
        .map(
            c ->
                new ConsentResponse(
                    c.getId(),
                    c.getClient().getClientId(),
                    Arrays.asList(c.getScopes().split("\\s+")),
                    c.getCreatedAt()))
        .toList();
  }

  @Transactional
  public void revokeConsent(String userId, String clientId) {
    revocations.revokeConsent(userId, clientId);
  }
}
