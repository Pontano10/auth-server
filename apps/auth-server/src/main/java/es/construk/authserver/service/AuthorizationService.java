package es.construk.authserver.service;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.jpa.entity.AuthCode;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.repository.AuthCodeRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.util.OAuthScopes;
import es.construk.authserver.util.OAuthUris;
import es.construk.authserver.util.OidcClaimsRequest;
import es.construk.authserver.util.ResourceIndicators;
import es.construk.authserver.util.TokenDigests;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@RequiredArgsConstructor
@Service
public class AuthorizationService {
  private static final SecureRandom RANDOM = new SecureRandom();
  private final ClientRepository clientRepo;
  private final AuthCodeRepository codeRepo;
  private final UserRepository userRepo;
  private final ConsentService consentService;
  private final AppBlockService appBlocks;
  private final PairwiseSubjectService pairwiseSubjects;
  private final ClientIdMetadataDocumentPolicy clientIdMetadataPolicy;

  @org.springframework.beans.factory.annotation.Autowired
  private es.construk.authserver.jpa.repository.AudienceRepository audiences;

  @org.springframework.beans.factory.annotation.Autowired private JwtService jwtService;
  @org.springframework.beans.factory.annotation.Autowired private OpSessionManager opSessions;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private GroupSelection groupSelection;
  @Transactional
  public String validateAuthorizeParams(AuthorizeRequest r) {
    if (r.getResponseMode() != null && !"query".equals(r.getResponseMode()))
      throw new es.construk.authserver.exception.UnsupportedResponseModeException();
    // Never send an error to a redirect supplied by an unknown/untrusted client.
    Client c = validateRedirect(r.getClientId(), r.getRedirectUri());
    String resource;
    try {
      resource = ResourceIndicators.validate(r.getResource());
    } catch (es.construk.authserver.exception.OAuthJsonException exception) {
      throw redirectError(r, "invalid_target");
    }
    List<String> assignedResources =
        audiences == null ? List.of() : audiences.findAudValuesByClientId(c.getClientId());
    if (resource != null
        ? audiences == null || !assignedResources.contains(resource)
        : assignedResources.size() > 1) throw redirectError(r, "invalid_target");
    if (r.getRequestObject() != null) throw redirectError(r, "request_not_supported");
    if (r.getRequestUri() != null) throw redirectError(r, "request_uri_not_supported");
    if (r.getMaxAge() != null && r.getMaxAge() < 0) throw redirectError(r, "invalid_request");
    if (r.getResponseType() == null || r.getResponseType().isEmpty())
      throw redirectError(r, "invalid_request");
    if (!"code".equals(r.getResponseType())) {
      throw redirectError(r, "unsupported_response_type");
    }
    if (r.getScope() == null) throw redirectError(r, "invalid_request");
    if (!OAuthScopes.isValid(r.getScope())) {
      throw redirectError(r, "invalid_scope");
    }
    Set<String> scopes = OAuthScopes.parse(r.getScope());
    Set<String> allowed =
        c.getAllowedScopes().stream().map(s -> s.getScope()).collect(Collectors.toSet());
    if (!scopes.contains("openid") || !GroupSelection.allowed(c, allowed, scopes))
      throw redirectError(r, "invalid_scope");
    if (c.getAllowedGrantTypes().stream()
        .noneMatch(g -> "authorization_code".equals(g.getGrantType()))) {
      throw redirectError(r, "unauthorized_client");
    }
    if (scopes.contains("offline_access")
        && c.getAllowedGrantTypes().stream()
            .noneMatch(g -> "refresh_token".equals(g.getGrantType())))
      throw redirectError(r, "invalid_scope");
    try {
      OidcClaimsRequest.validate(r.getClaims(), c.getAllowedClaims(), r.getScope());
    } catch (OidcClaimsRequest.RequestException ex) {
      throw redirectError(r, ex.oauthError());
    }
    boolean hasChallenge = r.getCodeChallenge() != null && !r.getCodeChallenge().isBlank();
    if (c.isRequirePkce() || !c.isConfidential() || hasChallenge) {
      if (!"S256".equals(r.getCodeChallengeMethod())
          || !hasChallenge
          || !r.getCodeChallenge().matches("[A-Za-z0-9_-]{43}"))
        throw redirectError(r, "invalid_request");
    } else if (r.getCodeChallengeMethod() != null && !r.getCodeChallengeMethod().isBlank()) {
      throw redirectError(r, "invalid_request");
    }
    if (r.getPrompt() != null) {
      if (!OAuthScopes.isValid(r.getPrompt())) throw redirectError(r, "invalid_request");
      var prompts = Arrays.asList(r.getPrompt().split(" "));
      if (!Set.of("none", "login", "consent", "select_account").containsAll(prompts)
          || (prompts.contains("none") && prompts.size() != 1))
        throw redirectError(r, "invalid_request");
    }
    if ((r.getState() != null && r.getState().length() > 128)
        || (r.getNonce() != null && r.getNonce().length() > 128))
      throw redirectError(r, "invalid_request");
    return hintedSubject(r);
  }

  private String hintedSubject(AuthorizeRequest request) {
    if (request.getIdTokenHint() == null) return null;
    var claims = jwtService.validateAuthorizationHint(request.getIdTokenHint(), request.getClientId());
    return pairwiseSubjects.internalUserId(request.getClientId(), claims.getSubject());
  }

  @Transactional(readOnly = true)
  public Client validateRedirect(String clientId, String redirectUri) {
    if (clientId == null || clientId.isBlank()) throw new OAuthJsonException("invalid_request");
    Client client =
        clientRepo.findById(clientId).orElseThrow(() -> new OAuthJsonException("invalid_request"));
    if (!clientIdMetadataPolicy.accepts(client)
        || !OAuthUris.isSafeRedirect(redirectUri)
        || client.getRedirectUris().stream()
            .map(ClientRedirectUri::getUri)
            .noneMatch(redirectUri::equals)) {
      throw new OAuthJsonException("invalid_request");
    }
    return client;
  }

  public String getLoggedUserIdOrThrow() {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken) {
      throw new IllegalStateException("No hay usuario autenticado");
    }
    Object p = auth.getPrincipal();
    if (p instanceof SecurityUser su) {
      User current =
          userRepo
              .findById(su.getUserId())
              .filter(User::isEnabled)
              .orElseThrow(() -> new OAuthJsonException("access_denied"));
      if (!Objects.equals(current.getPasswordChangedAt(), su.getPasswordChangedAt())) {
        throw new OAuthJsonException("login_required");
      }
      return su.getUserId();
    }

    // Fallback si por alguna razón no es SecurityUser
    String username = auth.getName();
    return userRepo
        .findByUsername(username)
        .filter(User::isEnabled)
        .map(User::getUserId)
        .orElseThrow(() -> new IllegalStateException("Usuario no encontrado: " + username));
  }

  @Transactional
  public String issueAuthorizationCode(AuthorizeRequest r, String userId) {
    return issueAuthorizationCode(r, userId, null);
  }

  @Transactional
  public String issueAuthorizationCode(
      AuthorizeRequest r,
      String userId,
      es.construk.authserver.web.AuthenticationEvidence evidence) {
    return issueAuthorizationCode(r, userId, evidence, null);
  }

  @Transactional
  public String issueAuthorizationCode(
      AuthorizeRequest r,
      String userId,
      es.construk.authserver.web.AuthenticationEvidence evidence,
      String opSessionId) {
    return issueAuthorizationCode(r, userId, evidence, opSessionId, null);
  }

  @Transactional
  public String issueAuthorizationCode(
      AuthorizeRequest r,
      String userId,
      es.construk.authserver.web.AuthenticationEvidence evidence,
      String opSessionId,
      String consentReceipt) {
    return issueAuthorizationCode(r, userId, evidence, opSessionId, consentReceipt, null);
  }

  /**
   * {@code activeGroup} is the group chosen for a multigrupo client (P2.22): the code carries it as
   * the only {@code group:} selector and consent is judged without selectors. Null keeps the
   * request's scope as it came.
   */
  @Transactional
  public String issueAuthorizationCode(
      AuthorizeRequest r,
      String userId,
      es.construk.authserver.web.AuthenticationEvidence evidence,
      String opSessionId,
      String consentReceipt,
      String activeGroup) {
    validateAuthorizeParams(r);
    Client client = clientRepo.getReferenceById(r.getClientId());
    boolean selectable = GroupSelection.selectable(client);
    if (activeGroup != null && !selectable) throw redirectError(r, "invalid_scope");
    String consentScope = selectable ? GroupSelection.withoutSelectors(r.getScope()) : r.getScope();
    String codeScope =
        selectable ? GroupSelection.withSelector(r.getScope(), activeGroup) : r.getScope();
    if (activeGroup != null
        && groupSelection != null
        && !groupSelection.isActiveMember(userId, activeGroup))
      throw redirectError(r, "access_denied");
    User user =
        userRepo
            .findByUserIdForUpdate(userId)
            .filter(User::isEnabled)
            .orElseThrow(() -> redirectError(r, "access_denied"));

    if (client.getApp() != null && appBlocks.isBlocked(userId, client.getApp().getId()))
      throw redirectError(r, "access_denied");
    if (!OidcClaimsRequest.parse(r.getClaims())
        .subjectMatches(pairwiseSubjects.subjectForIssuance(client, userId)))
      throw redirectError(r, "access_denied");

    AuthCode ac = new AuthCode();
    String rawCode = randomUrlSafe(64);
    ac.setCode(TokenDigests.digest(rawCode));
    ac.setClient(client);
    ac.setUser(user);
    ac.setSecurityEpoch(user.getSecurityEpoch());
    if (evidence != null && evidence.securityEpoch() != user.getSecurityEpoch())
      throw redirectError(r, "login_required");
    if (opSessionId != null) {
      try {
        ac.setBinding(opSessions.bind(opSessionId, userId, client));
      } catch (OAuthJsonException ex) {
        throw redirectError(r, ex.getCode());
      }
    }
    ac.setClaimsRequest(OidcClaimsRequest.parse(r.getClaims()).canonicalJson());
    if (opSessionId != null || ac.getClaimsRequest() != null) {
      String current =
          ac.getClaimsRequest() == null
              ? consentService.currentReceiptForUpdate(userId, client.getClientId(), consentScope)
              : consentService.currentReceiptForUpdate(
                  userId, client.getClientId(), consentScope, ac.getClaimsRequest());
      if (current == null
          || (r.hasPrompt("consent") && consentReceipt == null)
          || (consentReceipt != null && !consentReceipt.equals(current)))
        throw redirectError(r, "consent_required");
      ac.setConsentId(current);
    }
    ac.setRedirectUri(r.getRedirectUri());
    ac.setScopes(OAuthScopes.canonical(codeScope));
    ac.setResource(r.getResource());
    if (evidence != null) {
      ac.setAuthenticatedAt(evidence.authenticatedAt());
      ac.setFactorProof(evidence.factorProof());
      ac.setAuthenticationMethods(String.join(" ", evidence.methods()));
    }
    ac.setCodeChallenge(r.getCodeChallenge() == null ? "" : r.getCodeChallenge());
    ac.setCodeChallengeMethod(r.getCodeChallengeMethod() == null ? "" : r.getCodeChallengeMethod());
    ac.setNonce(r.getNonce() == null ? "" : r.getNonce());
    ac.setState(r.getState() == null ? "" : r.getState());
    ac.setExpiresAt(Instant.now().plus(Duration.ofMinutes(2)));
    ac.setUsed(false);
    codeRepo.save(ac);
    return rawCode;
  }

  public void validateCodeState(AuthCode code) {
    if (code.getSecurityEpoch() != code.getUser().getSecurityEpoch())
      throw new OAuthJsonException("invalid_grant");
    if (code.getClient().getApp() != null
        && appBlocks.isBlocked(code.getUser().getUserId(), code.getClient().getApp().getId()))
      throw new OAuthJsonException("invalid_grant");
    final OidcClaimsRequest.Request claims;
    try {
      claims =
          OidcClaimsRequest.validate(
              code.getClaimsRequest(), code.getClient().getAllowedClaims(), code.getScopes());
    } catch (OidcClaimsRequest.RequestException ex) {
      throw new OAuthJsonException("invalid_grant");
    }
    if (code.getBinding() != null || !claims.isEmpty()) {
      boolean currentReceipt =
          code.getClaimsRequest() == null
              ? consentService.isCurrentReceiptForUpdate(
                  code.getUser().getUserId(),
                  code.getClient().getClientId(),
                  code.getScopes(),
                  code.getConsentId())
              : consentService.isCurrentReceiptForUpdate(
                  code.getUser().getUserId(),
                  code.getClient().getClientId(),
                  code.getScopes(),
                  code.getClaimsRequest(),
                  code.getConsentId());
      if (!currentReceipt) throw new OAuthJsonException("invalid_grant");
    }
  }

  public void validateGrant(Client client, String grant) {
    boolean allowed =
        client.getAllowedGrantTypes().stream()
            .anyMatch(gt -> grant.equalsIgnoreCase(gt.getGrantType()));
    if (!allowed) throw new OAuthJsonException("unauthorized_client");
  }

  private static String randomUrlSafe(int bytes) {
    byte[] b = new byte[bytes];
    RANDOM.nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  private OAuthRedirectException redirectError(AuthorizeRequest r, String code) {
    // Lanza excepción que tu @ControllerAdvice convierte en 302 a redirect_uri con ?error=&state=
    return new OAuthRedirectException(code, r.getRedirectUri(), r.getState());
  }
}
