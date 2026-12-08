package es.construk.authserver.controller;

import static es.construk.authserver.web.AuthHandlers.ip;
import static es.construk.authserver.web.AuthHandlers.ua;

import es.construk.authserver.Constants;
import es.construk.authserver.data.request.AuthorizeRequest;
import es.construk.authserver.data.response.OpenIdConfigurationResponse;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.exception.PasswordExpiredException;
import es.construk.authserver.security.AccountSecurityService;
import es.construk.authserver.service.*;
import es.construk.authserver.util.OAuthUris;
import es.construk.authserver.util.OAuthParameters;
import es.construk.authserver.util.ResourceIndicators;
import es.construk.authserver.web.PreAuthContext;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.UriComponentsBuilder;

@RestController
public class AuthController {
  /** Largest idle time the session settings allow (30 days). */
  static final int AUTHENTICATED_IDLE_SECONDS = 2_592_000;

  private final DiscoveryService discoveryService;
  private final PushedAuthorizationRequestService pushedAuthorizationRequests;
  private final AuthorizationService authorizationService;
  private final TokenService tokenService;
  private final ConsentService consentService;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private es.construk.authserver.service.GroupSelection groupSelection;
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private es.construk.authserver.service.LoginMethodPolicyService loginMethods;
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private es.construk.authserver.service.BrowserAccountService browserAccounts;
  private final MfaPolicyService mfaPolicyService;
  private final AuthLoginEventService authLoginEventService;
  private final AccountSecurityService accountSecurityService;
  private final OpSessionManager opSessions;
  private final PasskeyService passkeys;
  private final es.construk.authserver.service.SessionSecurityService sessionSecurity;

  public AuthController(
      DiscoveryService discoveryService,
      PushedAuthorizationRequestService pushedAuthorizationRequests,
      AuthorizationService authorizationService,
      TokenService tokenService,
      ConsentService consentService,
      MfaPolicyService mfaPolicyService,
      AuthLoginEventService authLoginEventService,
      AccountSecurityService accountSecurityService,
      OpSessionManager opSessions,
      PasskeyService passkeys,
      es.construk.authserver.service.SessionSecurityService sessionSecurity) {
    this.discoveryService = discoveryService;
    this.pushedAuthorizationRequests = pushedAuthorizationRequests;
    this.authorizationService = authorizationService;
    this.tokenService = tokenService;
    this.consentService = consentService;
    this.mfaPolicyService = mfaPolicyService;
    this.authLoginEventService = authLoginEventService;
    this.accountSecurityService = accountSecurityService;
    this.opSessions = opSessions;
    this.passkeys = passkeys;
    this.sessionSecurity = sessionSecurity;
  }

  @GetMapping(
      value = Constants.AuthServer.WELL_KNOWN_OPENID_CONFIGURATION,
      produces = MediaType.APPLICATION_JSON_VALUE)
  public ResponseEntity<OpenIdConfigurationResponse> wellKnownOpenIdConfiguration() {
    return ResponseEntity.ok(discoveryService.discovery());
  }

  @PostMapping(
      value = Constants.AuthServer.PUSHED_AUTHORIZATION_REQUEST,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  public ResponseEntity<Map<String, Object>> pushedAuthorizationRequest(
      HttpServletRequest request) {
    var pushed = pushedAuthorizationRequests.push(request);
    return ResponseEntity.status(HttpStatus.CREATED)
        .cacheControl(org.springframework.http.CacheControl.noStore())
        .header("Pragma", "no-cache")
        .body(
            Map.of(
                "request_uri", pushed.requestUri(),
                "expires_in", pushed.expiresIn()));
  }

  @PostMapping(
      value = Constants.AuthServer.AUTHORIZE,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public ResponseEntity<Void> authorizePost(HttpServletRequest request) {
    return authorize(pushedAuthorizationRequests.authorizationRequest(request), request);
  }

  @GetMapping(value = Constants.AuthServer.AUTHORIZE)
  public ResponseEntity<Void> authorizeGet(HttpServletRequest request) {
    return authorize(pushedAuthorizationRequests.authorizationRequest(request), request);
  }

  private ResponseEntity<Void> authorize(AuthorizeRequest req, HttpServletRequest httpReq) {
    String clientId = req.getClientId(), redirectUri = req.getRedirectUri();
    String scope = req.getScope(), state = req.getState();
    Long maxAge = req.getMaxAge();

    // 1) Validaciones sintácticas
    String hintedSubject = authorizationService.validateAuthorizeParams(req);
    if (req.getAcrValues() != null
        && req.getAcrValues().length() > es.construk.authserver.service.AcrLevels.MAX_REQUEST_LENGTH)
      throw new OAuthRedirectException("invalid_request", redirectUri, state);

    var session = httpReq.getSession(true);
    synchronized (session) {
      try {
        session.getCreationTime();
      } catch (IllegalStateException ex) {
        throw new OAuthRedirectException("login_required", redirectUri, state);
      }
      var auth =
          org.springframework.security.core.context.SecurityContextHolder.getContext()
              .getAuthentication();
      var evidence = es.construk.authserver.web.AuthenticationEvidence.get(session);
      boolean authenticated =
          auth != null
              && auth.isAuthenticated()
              && !(auth
                  instanceof
                  org.springframework.security.authentication.AnonymousAuthenticationToken);
      String userId;
      try {
        userId = authenticated ? authorizationService.getLoggedUserIdOrThrow() : null;
      } catch (es.construk.authserver.exception.OAuthJsonException ex) {
        throw new OAuthRedirectException(ex.getCode(), redirectUri, state);
      }
      // Before sign-in the short server timeout limits abandoned flows; once signed in, inactivity is
      // governed by the session settings (checked below), so the container only needs to outlive them.
      if (authenticated && session.getMaxInactiveInterval() < AUTHENTICATED_IDLE_SECONDS)
        session.setMaxInactiveInterval(AUTHENTICATED_IDLE_SECONDS);
      java.time.Instant previousActivity = authenticated ? opSessions.lastSeen(session) : null;
      String opSessionId = authenticated ? opSessions.current(session, userId, evidence) : null;
      if (opSessionId != null && browserAccounts != null) rememberAccount(httpReq, userId, opSessionId);
      if (authenticated && opSessionId == null) {
        authenticated = false;
        userId = null;
        evidence = null;
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
        session.removeAttribute("SPRING_SECURITY_CONTEXT");
        PreAuthContext.requireFreshAuthentication(session);
      }
      boolean differentIdentity =
          authenticated
              && req.getIdTokenHint() != null
              && !java.util.Objects.equals(hintedSubject, userId);
      String[] transaction = httpReq.getParameterValues("transaction_id");
      var ctx = transaction == null ? null : PreAuthContext.get(httpReq);
      // A continuation is single use: replaying a finished transaction in a signed-in session
      // must not mint another code. Without a signed-in user, a transaction that expired or was
      // lost with its session (old tab, bookmark, back button) just restarts as a fresh login.
      if (transaction != null && ctx == null && authenticated)
        throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
      if (ctx != null && !ctx.getReq().equals(req))
        throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
      boolean justReauthenticated = ctx != null && ctx.isReauthenticated();
      boolean sessionExceeded =
          authenticated
              && sessionSecurity.exceeded(
                  clientId,
                  evidence == null ? null : evidence.authenticatedAt(),
                  previousActivity,
                  java.time.Instant.now());
      // A client that does not accept the method this session signed in with asks for a new
      // sign-in with one it accepts (sign-in methods view).
      boolean methodRefused =
          authenticated
              && loginMethods != null
              && !loginMethods.sessionAllowed(
                  clientId,
                  evidence,
                  (String)
                      session.getAttribute(
                          es.construk.authserver.service.LoginMethodPolicyService.FEDERATED_SLUG));
      boolean tooOld =
          sessionExceeded
              || methodRefused
              || (maxAge != null
                  && (evidence == null
                      || maxAge == 0
                      || java.time.Duration.between(
                                  evidence.authenticatedAt(), java.time.Instant.now())
                              .getSeconds()
                          > maxAge));
      if (!authenticated
          || (ctx != null && ctx.isPasswordRequired())
          || (!justReauthenticated
              && (req.hasPrompt("login")
                  || (req.hasPrompt("select_account") && (ctx == null || !ctx.isAccountChosen()))
                  || tooOld
                  || differentIdentity))) {
        if (req.hasPrompt("none"))
          throw new OAuthRedirectException("login_required", redirectUri, state);
        if (ctx == null) ctx = PreAuthContext.start(session, req, userId);
        ctx.requirePassword();
        return ResponseEntity.status(HttpStatus.FOUND)
            .location(java.net.URI.create(httpReq.getContextPath() + ctx.page("login.html")))
            .build();
      }

      // 2) Usuario (ya autenticado por la cadena web)
      if (differentIdentity
          || (ctx != null && ctx.getUserId() != null && !ctx.getUserId().equals(userId)))
        throw new OAuthRedirectException("login_required", redirectUri, state);
      if (!accountSecurityService.isPwdAllowed(userId, clientId)
          || !accountSecurityService.isMfaAllowed(userId, clientId)) {
        throw new OAuthRedirectException("access_denied", redirectUri, state);
      }
      try {
        accountSecurityService.enforcePasswordAgeOrThrow(userId, clientId);
      } catch (PasswordExpiredException ex) {
        if (req.hasPrompt("none"))
          throw new OAuthRedirectException("interaction_required", redirectUri, state);
        // Preserve the validated client for the password-change form.
        if (ctx == null) ctx = PreAuthContext.start(session, req, userId);
        return ResponseEntity.status(HttpStatus.FOUND)
            .location(
                java.net.URI.create(
                    httpReq.getContextPath() + ctx.page("password.html") + "&expired"))
            .build();
      }

      // 3) Cargar/crear contexto de flujo
      if (ctx == null) ctx = PreAuthContext.start(session, req, userId);

      // 4) Decidir si hace falta MFA y/o consentimiento
      boolean emailPrimary = evidence != null && evidence.emailCodeSignIn();
      boolean passkeySignIn =
          passkeys.signInSatisfies(userId, evidence, ctx.getTransactionId());
      if (!ctx.isMfaOk()
          && !ctx.isRiskStepUp()
          && !passkeySignIn
          && mfaPolicyService.canStepUp(userId, clientId, emailPrimary)
          && authLoginEventService.requireRiskStepUp(userId, ip(httpReq), ua(httpReq)))
        ctx.setRiskStepUp(true);
      // `acr_values` asks for a second factor the way a risk signal does: on top of policy, never
      // instead of it, and only when this sign-in has not already reached the requested class.
      int requestedAcr = es.construk.authserver.service.AcrLevels.requested(req.getAcrValues());
      if (!ctx.isMfaOk()
          && !ctx.isRiskStepUp()
          && requestedAcr > 1
          && es.construk.authserver.service.AcrLevels.level(
                  evidence == null ? null : evidence.methods())
              // The strong class is pursued only when the person has a strong factor (P2.18).
              < (requestedAcr == 3 && mfaPolicyService.hasStrongFactor(userId)
                  ? 3
                  : Math.min(requestedAcr, 2))
          && mfaPolicyService.canStepUp(userId, ctx.getClientId(), emailPrimary)) ctx.setRiskStepUp(true);
      // An external provider's second factor never counts: when this server asks for MFA, the
      // person always proves it here (FEDERACION.md). A passkey sign-in is itself one factor; a
      // policy that asks for more than one goes on to /mfa for the rest.
      if (passkeySignIn
          && (mfaPolicyService.plan(userId, clientId).factors() > 1
              || !passkeys.signInAccepted(userId, clientId, evidence)))
        passkeySignIn = false;
      // A factor asked for beyond policy is done once this very transaction proved one: policy
      // names no method to compare it with.
      boolean extraFactorDone =
          ctx.isRiskStepUp()
              && ctx.isMfaOk()
              && !mfaPolicyService.isMfaRequired(userId, clientId)
              && evidence != null
              && evidence.methods().contains("mfa")
              && evidence.factorProof() != null
              && ctx.getTransactionId().equals(evidence.factorProof().getTransactionId())
              && evidence.factorProof().getVerifiedAt() != null
              && !evidence.factorProof().getVerifiedAt().isBefore(evidence.authenticatedAt());
      boolean needMfa =
          mfaPolicyService.isMfaRequired(userId, clientId, ctx.isRiskStepUp())
              && !passkeySignIn
              && !extraFactorDone
              && !passkeys.satisfies(
                  userId, clientId, evidence, ctx.isMfaOk() ? ctx.getTransactionId() : null);
      boolean consentStillCurrent =
          req.getClaims() == null
              ? consentService.isCurrentReceipt(userId, clientId, scope, ctx.getConsentId())
              : consentService.isCurrentReceipt(
                  userId, clientId, scope, req.getClaims(), ctx.getConsentId());
      if (ctx.isConsentOk() && !consentStillCurrent) ctx.clearConsent();
      boolean consentSatisfied =
          req.getClaims() == null
              ? consentService.isConsentSatisfied(userId, clientId, scope)
              : consentService.isConsentSatisfied(userId, clientId, scope, req.getClaims());
      // An own (first-party) client skips the screen, never the record: consent is stored once the
      // sign-in is otherwise complete. prompt=consent still shows it.
      if (!consentSatisfied && !ctx.isConsentOk() && !needMfa && !req.hasPrompt("consent")) {
        String implicit =
            consentService.acceptFirstParty(userId, clientId, scope, req.getClaims(), session);
        if (implicit != null) {
          ctx.approveConsent(implicit);
          consentSatisfied = true;
        }
      }
      boolean needConsent =
          (!consentSatisfied || req.hasPrompt("consent"))
              && !ctx.isConsentOk();

      // 4b) Multigrupo (P2.22): grupo activo de un cliente que deja elegirlo. La pertenencia se
      // comprueba aquí y otra vez al emitir el código; nunca se fía de la petición.
      String activeGroup = null;
      boolean needGroup = false;
      var groupMode =
          groupSelection == null
              ? es.construk.authserver.jpa.entity.GroupMode.ALL
              : groupSelection.modeOf(clientId);
      if (groupMode.selectable()) {
        String requestedGroup = es.construk.authserver.service.GroupSelection.selected(scope);
        var mine =
            groupSelection.activeGroups(userId).stream()
                .map(es.construk.authserver.jpa.entity.UserGroup::getSlug)
                .toList();
        boolean choose = groupMode == es.construk.authserver.jpa.entity.GroupMode.CHOOSE;
        if (requestedGroup != null && mine.contains(requestedGroup)) activeGroup = requestedGroup;
        else if (ctx.getChosenGroup() != null && mine.contains(ctx.getChosenGroup()))
          activeGroup = ctx.getChosenGroup();
        else if (requestedGroup != null && !choose)
          throw new OAuthRedirectException("access_denied", redirectUri, state);
        else if (choose && mine.size() == 1) activeGroup = mine.get(0);
        else if (choose && mine.size() > 1) needGroup = true;
      }

      // prompt=none: si hace falta interacción → error
      if (req.hasPrompt("none") && (needMfa || needConsent || needGroup)) {
        PreAuthContext.complete(session, ctx);
        String err = needConsent ? "consent_required" : "interaction_required";
        var loc = OAuthUris.response(redirectUri, "error", err, state);
        return ResponseEntity.status(HttpStatus.FOUND).location(loc).build();
      }

      // 5) Gateos
      String ctxPath = httpReq.getContextPath() != null ? httpReq.getContextPath() : "";
      if (needMfa) {
        var loc =
            UriComponentsBuilder.fromPath(ctxPath + "/mfa")
                .queryParam("transaction_id", ctx.getTransactionId())
                .build(true)
                .toUri();
        return ResponseEntity.status(HttpStatus.FOUND).location(loc).build();
      }
      if (needConsent) {
        var loc =
            UriComponentsBuilder.fromPath(ctxPath + "/consent")
                .queryParam("transaction_id", ctx.getTransactionId())
                .build(true)
                .toUri();
        return ResponseEntity.status(HttpStatus.FOUND).location(loc).build();
      }
      if (needGroup) {
        var loc =
            UriComponentsBuilder.fromPath(ctxPath + "/group-select")
                .queryParam("transaction_id", ctx.getTransactionId())
                .build(true)
                .toUri();
        return ResponseEntity.status(HttpStatus.FOUND).location(loc).build();
      }

      // 6) Emitir code (todo satisfecho)
      String code =
          authorizationService.issueAuthorizationCode(
              req, userId, evidence, opSessionId, ctx.getConsentId(), activeGroup);

      // Login completo: registra éxito global para este client (incluye casos sin MFA y/o sin
      // consentimiento).
      authLoginEventService.logSuccessLogin(
          userId,
          clientId,
          ip(httpReq),
          ua(httpReq),
          httpReq.getHeader("X-Device-Id"),
          httpReq.getHeader("X-IMEI"),
          httpReq.getHeader("X-App-Version"),
          opSessions.sid(opSessionId, clientId));
      var location = OAuthUris.response(redirectUri, "code", code, state);

      // limpiar contexto
      PreAuthContext.complete(session, ctx);
      return ResponseEntity.status(HttpStatus.FOUND).location(location).build();
    }
  }

  @PostMapping(
      value = Constants.AuthServer.TOKEN,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE,
      params = "grant_type=authorization_code")
  public ResponseEntity<Map<String, Object>> tokenAuthCode(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request,
      @RequestParam("grant_type") String grantType,
      @RequestParam("code") String code,
      @RequestParam("redirect_uri") String redirectUri,
      @RequestParam(value = "client_id", required = false) String clientId,
      @RequestParam(value = "client_secret", required = false) String clientSecret,
      @RequestParam(value = "client_assertion_type", required = false) String clientAssertionType,
      @RequestParam(value = "client_assertion", required = false) String clientAssertion,
      @RequestParam(value = "code_verifier", required = false) String codeVerifier) {
    Map<String, Object> body =
        tokenService.exchangeCodeForTokens(
            authorization,
            code,
            redirectUri,
            clientId,
            clientSecret,
            clientAssertionType,
            clientAssertion,
            codeVerifier,
            ResourceIndicators.singleRaw(request.getParameterMap()),
            es.construk.authserver.service.DpopProofService.Proofs.of(request));
    es.construk.authserver.ops.AuthMetrics.tokenIssued("authorization_code");
    return ResponseEntity.ok(body);
  }

  // Refresh Token
  @PostMapping(
      value = Constants.AuthServer.TOKEN,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE,
      params = "grant_type=refresh_token")
  public ResponseEntity<Map<String, Object>> tokenRefresh(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request,
      @RequestParam("grant_type") String grantType,
      @RequestParam("refresh_token") String refreshToken,
      @RequestParam(value = "client_id", required = false) String clientId,
      @RequestParam(value = "client_secret", required = false) String clientSecret,
      @RequestParam(value = "client_assertion_type", required = false) String clientAssertionType,
      @RequestParam(value = "client_assertion", required = false) String clientAssertion,
      @RequestParam(value = "scope", required = false) String scope) {
    Map<String, Object> body =
        tokenService.exchangeRefreshToken(
            authorization,
            refreshToken,
            clientId,
            clientSecret,
            clientAssertionType,
            clientAssertion,
            scope,
            ResourceIndicators.singleRaw(request.getParameterMap()),
            es.construk.authserver.service.DpopProofService.Proofs.of(request));
    es.construk.authserver.ops.AuthMetrics.tokenIssued("refresh_token");
    return ResponseEntity.ok(body);
  }

  @PostMapping(
      value = Constants.AuthServer.TOKEN,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE,
      params = "grant_type=client_credentials")
  public ResponseEntity<Map<String, Object>> tokenClientCredentials(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request) {
    Map<String, String[]> parameters = request.getParameterMap();
    String grantType = OAuthParameters.single(parameters, "grant_type");
    if (!"client_credentials".equals(grantType))
      throw new es.construk.authserver.exception.OAuthJsonException("invalid_request");
    Map<String, Object> body =
        tokenService.issueClientCredentials(
            authorization,
            OAuthParameters.single(parameters, "client_id"),
            OAuthParameters.single(parameters, "client_secret"),
            OAuthParameters.single(parameters, "client_assertion_type"),
            OAuthParameters.single(parameters, "client_assertion"),
            OAuthParameters.single(parameters, "scope"),
            ResourceIndicators.singleRaw(parameters),
            es.construk.authserver.service.DpopProofService.Proofs.of(request));
    es.construk.authserver.ops.AuthMetrics.tokenIssued("client_credentials");
    return ResponseEntity.ok(body);
  }

  @PostMapping(
      value = Constants.AuthServer.TOKEN,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE,
      params = "grant_type=" + TokenService.TOKEN_EXCHANGE_GRANT)
  public ResponseEntity<Map<String, Object>> tokenExchange(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      HttpServletRequest request) {
    Map<String, String[]> parameters = request.getParameterMap();
    Map<String, Object> body =
        tokenService.exchangeToken(
            authorization,
            OAuthParameters.single(parameters, "client_id"),
            OAuthParameters.single(parameters, "client_secret"),
            OAuthParameters.single(parameters, "client_assertion_type"),
            OAuthParameters.single(parameters, "client_assertion"),
            OAuthParameters.single(parameters, "subject_token"),
            OAuthParameters.single(parameters, "subject_token_type"),
            OAuthParameters.single(parameters, "requested_token_type"),
            OAuthParameters.single(parameters, "scope"),
            OAuthParameters.single(parameters, "resource"),
            OAuthParameters.single(parameters, "audience"),
            es.construk.authserver.service.DpopProofService.Proofs.of(request));
    es.construk.authserver.ops.AuthMetrics.tokenIssued("token_exchange");
    return ResponseEntity.ok(body);
  }

  @PostMapping(
      value = Constants.AuthServer.TOKEN,
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public ResponseEntity<Map<String, Object>> unsupportedGrant(
      @RequestParam(value = "grant_type", required = false) String grantType) {
    throw new es.construk.authserver.exception.OAuthJsonException(
        grantType == null || grantType.isEmpty() ? "invalid_request" : "unsupported_grant_type");
  }

  /** The account chooser of the login page learns that this browser signed in as the user. */
  private void rememberAccount(HttpServletRequest request, String userId, String opSessionId) {
    if (org.springframework.web.context.request.RequestContextHolder.getRequestAttributes()
        instanceof org.springframework.web.context.request.ServletRequestAttributes attributes) {
      try {
        browserAccounts.remember(request, attributes.getResponse(), userId, opSessionId);
      } catch (RuntimeException ex) {
        // The chooser is a convenience: failing to record the card never blocks the sign-in.
        org.slf4j.LoggerFactory.getLogger(AuthController.class)
            .warn("Account chooser not updated ({})", ex.getClass().getSimpleName());
      }
    }
  }
}
