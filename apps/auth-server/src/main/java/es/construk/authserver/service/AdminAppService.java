package es.construk.authserver.service;

import es.construk.authserver.data.request.AppCreateRequest;
import es.construk.authserver.data.request.AppUpdateRequest;
import es.construk.authserver.data.request.ClientCreateRequest;
import es.construk.authserver.data.request.ClientUpdateRequest;
import es.construk.authserver.data.response.AppResponse;
import es.construk.authserver.data.response.ClientResponse;
import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientAuthMethod;
import es.construk.authserver.jpa.entity.client.ClientGrantType;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientScope;
import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AuthCodeRepository;
import es.construk.authserver.jpa.repository.ClientAudienceRepository;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.ConsentRepository;
import es.construk.authserver.jpa.repository.ServiceAccessTokenRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.OAuthUris;
import es.construk.authserver.util.OidcClaimsRequest;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminAppService {

  private final AppRepository appRepository;
  private final ClientRepository clientRepository;
  private final EntityManager entityManager;
  private final PasswordEncoder passwordEncoder;
  private final ClientJwksValidator clientJwksValidator;
  private final AuditLogService auditLogService;
  private final AppAdminUserRepository appAdminUserRepository;
  private final AppManagementAccessService appManagementAccessService;
  private final ClientAudienceRepository clientAudienceRepository;
  private final es.construk.authserver.jpa.repository.ClientAttributeRepository clientAttributes;
  private final AuthCodeRepository authCodeRepository;
  private final ConsentRepository consentRepository;
  private final TokenRepository tokenRepository;
  private final ServiceAccessTokenRepository serviceAccessTokenRepository;
  private final GrantLifecycleService grants;
  private final BackchannelDestinationPolicy backchannelPolicy;
  private final PairwiseSubjectService pairwiseSubjects;
  private final IdTokenSigningAlgorithms idTokenSigningAlgorithms;
  private final ScopeSettingsCleanup scopeSettings;

  /** Keeps the MFA policy in step with the old per-client fields; absent in hand-built tests. */
  @org.springframework.beans.factory.annotation.Autowired(required = false)
  private MfaScopePolicyService mfaScopes;

  private static final long DEFAULT_ACCESS_TTL = 900L;
  private static final long DEFAULT_ID_TTL = 900L;
  private static final long DEFAULT_REFRESH_TTL = 2_592_000L;

  // === Apps ===
  @Transactional(readOnly = true)
  public List<AppResponse> listApps() {
    Authentication auth = SecurityContextHolder.getContext().getAuthentication();
    List<App> apps;
    if (appManagementAccessService.isSuperadmin(auth)) {
      apps = appRepository.findAll();
    } else if (appManagementAccessService.isAdmin(auth)) {
      String userId = appManagementAccessService.currentUserId(auth);
      apps = (userId == null) ? List.of() : appAdminUserRepository.findAppsManagedByUserId(userId);
    } else {
      apps = List.of();
    }

    return apps.stream().map(this::toResponse).toList();
  }

  @Transactional(readOnly = true)
  public AppResponse getApp(String code) {
    appManagementAccessService.requireCanManageApp(code);
    App app = findApp(code);
    return toResponse(app);
  }

  @Transactional
  public AppResponse createApp(AppCreateRequest req) {
    if (appRepository.findByCode(req.code()).isPresent()) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "El código de aplicación ya existe");
    }
    App app = new App();
    app.setCode(req.code().trim());
    app.setName(req.name().trim());
    app.setDescription(trimToNull(req.description()));
    if (req.accessTokenFormat() != null)
      app.setAccessTokenFormat(parseFormat(req.accessTokenFormat()));
    App saved = appRepository.save(app);
    auditLogService.record("CREATE_APP", "APP", saved.getCode(), saved.getCode(), null);
    return toResponse(saved);
  }

  @Transactional
  public AppResponse updateApp(String code, AppUpdateRequest req) {
    App app = findApp(code);
    app.setName(req.name().trim());
    app.setDescription(trimToNull(req.description()));
    if (req.accessTokenFormat() != null)
      app.setAccessTokenFormat(parseFormat(req.accessTokenFormat()));
    App saved = appRepository.save(app);
    auditLogService.record("UPDATE_APP", "APP", saved.getCode(), saved.getCode(), null);
    return toResponse(saved);
  }

  @Transactional
  public void deleteApp(String code) {
    App app = findApp(code);
    appRepository.delete(app);
    scopeSettings.app(app.getCode());
    auditLogService.record("DELETE_APP", "APP", app.getCode(), app.getCode(), null);
  }

  // === Clients ===
  @Transactional(readOnly = true)
  public List<ClientResponse> listClients(String appCode) {
    appManagementAccessService.requireCanManageApp(appCode);
    findApp(appCode); // asegura 404 si no existe
    return clientRepository.findByApp_Code(appCode).stream().map(this::toResponse).toList();
  }

  @Transactional(readOnly = true)
  public ClientResponse getClient(String clientId) {
    Client c =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(c);
    return toResponse(c);
  }

  private void requireCanManageClient(Client client) {
    appManagementAccessService.requireCanManageApp(
        client.getApp() == null ? "GLOBAL" : client.getApp().getCode());
  }

  @Transactional
  public ClientResponse createClient(String appCode, ClientCreateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    String clientId = req.clientId().trim();
    if (!StringUtils.hasText(clientId)) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "El client_id es obligatorio");
    }
    if (clientRepository.existsById(clientId)) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "El client_id ya existe");
    }
    App app = findApp(appCode);
    Client client = new Client();
    client.setClientId(clientId);
    client.setApp(app);
    client.setBackchannelLogoutUri(trimToNull(req.backchannelLogoutUri()));
    client.setBackchannelLogoutSessionRequired(
        Boolean.TRUE.equals(req.backchannelLogoutSessionRequired()));
    if (req.accessTokenFormat() != null)
      client.setAccessTokenFormat(parseFormat(req.accessTokenFormat()));
    client.setSubjectType(parseSubjectType(req.subjectType(), SubjectType.PUBLIC));
    client.setSectorIdentifierUri(trimToNull(req.sectorIdentifierUri()));
    client.setIdTokenSignedResponseAlg(requireAvailableIdTokenAlgorithm(req.idTokenSignedResponseAlg()));
    client.setAllowedClaims(validateAllowedClaims(req.allowedClaims()));

    boolean confidential = Boolean.TRUE.equals(req.confidential());
    ClientAuthMethod authMethod =
        createAuthMethod(req.tokenEndpointAuthMethod(), confidential);
    String signingAlgorithm = normalizeSigningAlgorithm(req.tokenEndpointAuthSigningAlg());
    client.setConfidential(confidential);
    client.setTokenEndpointAuthMethod(authMethod.value());
    client.setTokenEndpointAuthSigningAlg(signingAlgorithm);
    client.setRequirePkce(!confidential || Boolean.TRUE.equals(req.requirePkce()));
    client.setRequireMfa(Boolean.TRUE.equals(req.requireMfa()));
    client.setMfaMethod(trimToNull(req.mfaMethod()));
    client.setAccessTokenTtl(defaultLong(req.accessTokenTtl(), DEFAULT_ACCESS_TTL));
    client.setIdTokenTtl(defaultLong(req.idTokenTtl(), DEFAULT_ID_TTL));
    client.setRefreshTokenTtl(defaultLong(req.refreshTokenTtl(), DEFAULT_REFRESH_TTL));
    // Without explicit lifetimes a new client follows the session profile it inherits.
    client.setTokenLifetimesInherited(
        req.accessTokenTtl() == null && req.idTokenTtl() == null && req.refreshTokenTtl() == null);

    if (authMethod == ClientAuthMethod.PRIVATE_KEY_JWT) {
      if (StringUtils.hasText(req.secret()))
        throw badClient("private_key_jwt no admite secreto de cliente");
      client.setClientSecretHash(null);
      client.setClientJwks(validateClientJwks(req.clientJwks(), signingAlgorithm));
    } else if (authMethod == ClientAuthMethod.CLIENT_SECRET_BASIC
        || authMethod == ClientAuthMethod.CLIENT_SECRET_POST) {
      if (!StringUtils.hasText(req.secret())) {
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "El secreto es obligatorio para clientes confidenciales");
      }
      client.setClientSecretHash(passwordEncoder.encode(req.secret()));
      client.setClientJwks(null);
    } else {
      if (StringUtils.hasText(req.secret()) || StringUtils.hasText(req.clientJwks()))
        throw badClient("El método none no admite secreto ni claves");
      client.setClientSecretHash(null);
      client.setClientJwks(null);
    }

    replaceRedirectUris(client, req.redirectUris());
    replacePostLogoutUris(client, req.postLogoutRedirectUris());
    replaceScopes(client, req.scopes());
    replaceGrantTypes(client, req.grantTypes());

    validateClient(client);
    validatePairwiseRegistration(client);
    entityManager.persist(client);
    entityManager.flush();
    auditLogService.record("CREATE_CLIENT", "CLIENT", client.getClientId(), appCode, null);
    return toResponse(client);
  }

  @Transactional(readOnly = true)
  public boolean isParRequired(String clientId) {
    Client client =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    return client.isRequirePushedAuthorizationRequests();
  }

  /**
   * RFC 9126 {@code require_pushed_authorization_requests} (ASVS 10.4.13). When on, the client
   * must push its authorization request first; a plain {@code /authorize} gets {@code
   * invalid_request}. Codes already issued are not affected.
   */
  @Transactional
  public boolean setParRequired(String clientId, boolean required) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    if (client.isRequirePushedAuthorizationRequests() != required) {
      client.setRequirePushedAuthorizationRequests(required);
      clientRepository.save(client);
      auditLogService.record(
          "CLIENT_PAR_SET",
          "CLIENT",
          clientId,
          client.getApp() != null ? client.getApp().getCode() : null,
          "requirePushedAuthorizationRequests=" + required);
    }
    return client.isRequirePushedAuthorizationRequests();
  }

  @Transactional(readOnly = true)
  public boolean isDpopRequired(String clientId) {
    Client client =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    return client.isDpopBoundAccessTokens();
  }

  /**
   * RFC 9449 {@code dpop_bound_access_tokens} (ASVS 10.4.14). When on, every token request of the
   * client needs a DPoP proof and its tokens are bound to that key. Tokens already issued keep
   * working until they expire.
   */
  @Transactional
  public boolean setDpopRequired(String clientId, boolean required) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    if (client.isDpopBoundAccessTokens() != required) {
      client.setDpopBoundAccessTokens(required);
      clientRepository.save(client);
      auditLogService.record(
          "CLIENT_DPOP_SET",
          "CLIENT",
          clientId,
          client.getApp() != null ? client.getApp().getCode() : null,
          "dpopBoundAccessTokens=" + required);
    }
    return client.isDpopBoundAccessTokens();
  }

  @Transactional(readOnly = true)
  public es.construk.authserver.jpa.entity.GroupMode getGroupMode(String clientId) {
    Client client =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    return client.getGroupMode();
  }

  /**
   * Multigrupo (P2.22). A selectable mode lets the client name any group the person belongs to
   * with {@code group:<slug>}, so it is refused for a client of the global app (no groups there).
   */
  @Transactional
  public es.construk.authserver.jpa.entity.GroupMode setGroupMode(
      String clientId, es.construk.authserver.jpa.entity.GroupMode mode) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    if (mode.selectable() && (client.getApp() == null || "GLOBAL".equals(client.getApp().getCode())))
      throw new ResponseStatusException(
          HttpStatus.UNPROCESSABLE_ENTITY, "El modo multigrupo no aplica a clientes globales");
    if (client.getGroupMode() != mode) {
      client.setGroupMode(mode);
      clientRepository.save(client);
      auditLogService.record(
          "CLIENT_GROUP_MODE_SET",
          "CLIENT",
          clientId,
          client.getApp() != null ? client.getApp().getCode() : null,
          "groupMode=" + mode.name());
    }
    return client.getGroupMode();
  }

  @Transactional(readOnly = true)
  public boolean isFirstParty(String clientId) {
    return clientRepository
        .findById(clientId)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"))
        .isFirstParty();
  }

  /**
   * Marks a client as the installation's own, which skips its consent screen. The caller restricts
   * this to the global superadministrator; public clients never qualify.
   */
  @Transactional
  public boolean setFirstParty(String clientId, boolean firstParty) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    if (firstParty && !client.isConfidential())
      throw new ResponseStatusException(
          HttpStatus.UNPROCESSABLE_ENTITY,
          "Solo un cliente confidencial puede marcarse como propio");
    if (client.isFirstParty() != firstParty) {
      client.setFirstParty(firstParty);
      clientRepository.save(client);
      auditLogService.record(
          "CLIENT_FIRST_PARTY_SET",
          "CLIENT",
          clientId,
          client.getApp() != null ? client.getApp().getCode() : null,
          "firstParty=" + firstParty);
    }
    return client.isFirstParty();
  }

  @Transactional
  public ClientResponse updateClient(String clientId, ClientUpdateRequest req) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    requireCanManageClient(client);
    SubjectType originalSubjectType = client.getSubjectType();
    String originalSectorIdentifierUri = client.getSectorIdentifierUri();
    Set<String> originalRedirectUris = redirectUris(client);
    String originalSectorIdentifier =
        originalSubjectType == SubjectType.PAIRWISE
            ? pairwiseSectorIdentifier(client)
            : null;
    var accessTokenFormat =
        req.accessTokenFormat() == null
            ? client.getAccessTokenFormat()
            : parseFormat(req.accessTokenFormat());
    ClientAuthMethod currentAuthMethod = currentAuthMethod(client);
    ClientAuthMethod authMethod =
        updateAuthMethod(req.tokenEndpointAuthMethod(), req.confidential(), currentAuthMethod);
    boolean confidential = authMethod != ClientAuthMethod.NONE;
    if (req.confidential() != null && req.confidential() != confidential)
      throw badClient("confidential no coincide con tokenEndpointAuthMethod");
    String signingAlgorithm =
        req.tokenEndpointAuthSigningAlg() == null && authMethod == ClientAuthMethod.PRIVATE_KEY_JWT
            ? normalizeSigningAlgorithm(client.getTokenEndpointAuthSigningAlg())
            : normalizeSigningAlgorithm(req.tokenEndpointAuthSigningAlg());
    String clientSecretHash = client.getClientSecretHash();
    String clientJwks = client.getClientJwks();
    if (authMethod == ClientAuthMethod.PRIVATE_KEY_JWT) {
      if (StringUtils.hasText(req.secret()))
        throw badClient("private_key_jwt no admite secreto de cliente");
      String keys = req.clientJwks() == null ? clientJwks : trimToNull(req.clientJwks());
      clientJwks = validateClientJwks(keys, signingAlgorithm);
      clientSecretHash = null;
    } else if (authMethod == ClientAuthMethod.CLIENT_SECRET_BASIC
        || authMethod == ClientAuthMethod.CLIENT_SECRET_POST) {
      if (StringUtils.hasText(req.clientJwks()))
        throw badClient("Solo private_key_jwt admite claves públicas de cliente");
      clientJwks = null;
      if (StringUtils.hasText(req.secret()))
        clientSecretHash = passwordEncoder.encode(req.secret());
      if (!StringUtils.hasText(clientSecretHash))
        throw badClient("El método de secreto requiere registrar un secreto nuevo");
    } else {
      if (StringUtils.hasText(req.secret()) || StringUtils.hasText(req.clientJwks()))
        throw badClient("El método none no admite secreto ni claves");
      clientSecretHash = null;
      clientJwks = null;
    }
    client.setAccessTokenFormat(accessTokenFormat);
    client.setConfidential(confidential);
    client.setTokenEndpointAuthMethod(authMethod.value());
    client.setTokenEndpointAuthSigningAlg(signingAlgorithm);
    client.setClientSecretHash(clientSecretHash);
    client.setClientJwks(clientJwks);
    if (req.idTokenSignedResponseAlg() != null)
      client.setIdTokenSignedResponseAlg(
          requireAvailableIdTokenAlgorithm(req.idTokenSignedResponseAlg()));
    if (req.allowedClaims() != null)
      client.setAllowedClaims(validateAllowedClaims(req.allowedClaims()));
    if (req.backchannelLogoutUri() != null)
      client.setBackchannelLogoutUri(trimToNull(req.backchannelLogoutUri()));
    if (req.backchannelLogoutSessionRequired() != null)
      client.setBackchannelLogoutSessionRequired(req.backchannelLogoutSessionRequired());
    if (req.subjectType() != null) {
      client.setSubjectType(parseSubjectType(req.subjectType(), client.getSubjectType()));
      if (client.getSubjectType() == SubjectType.PUBLIC && req.sectorIdentifierUri() == null)
        client.setSectorIdentifierUri(null);
    }
    if (req.sectorIdentifierUri() != null)
      client.setSectorIdentifierUri(trimToNull(req.sectorIdentifierUri()));
    if (req.requirePkce() != null) {
      client.setRequirePkce(req.requirePkce());
    }
    if (req.requireMfa() != null) {
      client.setRequireMfa(req.requireMfa());
    }
    if (req.mfaMethod() != null) {
      client.setMfaMethod(trimToNull(req.mfaMethod()));
    }
    if (req.accessTokenTtl() != null) {
      client.setAccessTokenTtl(req.accessTokenTtl());
    }
    if (req.idTokenTtl() != null) {
      client.setIdTokenTtl(req.idTokenTtl());
    }
    if (req.refreshTokenTtl() != null) {
      client.setRefreshTokenTtl(req.refreshTokenTtl());
    }
    // The old fields still work (SDK, imports): explicit lifetimes make the client «Personalizado».
    if (req.accessTokenTtl() != null || req.idTokenTtl() != null || req.refreshTokenTtl() != null)
      client.setTokenLifetimesInherited(false);
    if (req.redirectUris() != null) {
      replaceRedirectUris(client, req.redirectUris());
    }
    if (req.postLogoutRedirectUris() != null) {
      replacePostLogoutUris(client, req.postLogoutRedirectUris());
    }
    if (req.scopes() != null) {
      replaceScopes(client, req.scopes());
    }
    if (req.grantTypes() != null) {
      replaceGrantTypes(client, req.grantTypes());
    }

    if (!client.isConfidential()) client.setRequirePkce(true);
    validateClient(client);
    boolean sectorSettingsChanged =
        originalSubjectType != client.getSubjectType()
            || !java.util.Objects.equals(
                originalSectorIdentifierUri, client.getSectorIdentifierUri())
            || !originalRedirectUris.equals(redirectUris(client));
    boolean identityPolicyChanged = originalSubjectType != client.getSubjectType();
    if (!identityPolicyChanged && originalSubjectType == SubjectType.PAIRWISE) {
      identityPolicyChanged =
          !java.util.Objects.equals(originalSectorIdentifier, pairwiseSectorIdentifier(client));
    }
    if (identityPolicyChanged && client.isSubjectIdentifierIssued())
      throw new ResponseStatusException(
          HttpStatus.CONFLICT,
          "No se puede cambiar subject_type o su sector tras emitir identidades; registra otro cliente");
    if (sectorSettingsChanged) validatePairwiseRegistration(client);
    else validateStoredPairwiseRegistration(client);
    Client saved = clientRepository.save(client);
    if (mfaScopes != null)
      mfaScopes.legacyClientFields(saved.getClientId(), req.requireMfa(), req.mfaMethod());
    auditLogService.record(
        "UPDATE_CLIENT",
        "CLIENT",
        saved.getClientId(),
        saved.getApp() != null ? saved.getApp().getCode() : null,
        null);
    return toResponse(saved);
  }

  @Transactional
  public void deleteClient(String clientId) {
    if (!clientRepository.existsById(clientId)) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado");
    }
    // Remove the client's credentials and links atomically; retain the independent audit log.
    tokenRepository.deleteAllByClientId(clientId);
    serviceAccessTokenRepository.deleteAllByClientId(clientId);
    authCodeRepository.deleteAllByClientId(clientId);
    grants.deleteClientState(clientId);
    consentRepository.deleteAllByClientId(clientId);
    clientAudienceRepository.deleteByIdClientId(clientId);
    clientAttributes.deleteByClientId(clientId);
    clientRepository.deleteById(clientId);
    scopeSettings.client(clientId);
    auditLogService.record("DELETE_CLIENT", "CLIENT", clientId, null, null);
  }

  // === Helpers ===
  private static es.construk.authserver.data.internal.AccessTokenFormat parseFormat(String value) {
    try {
      return es.construk.authserver.data.internal.AccessTokenFormat.valueOf(value);
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "accessTokenFormat debe ser INHERIT, OPAQUE o JWT");
    }
  }

  private App findApp(String code) {
    return appRepository
        .findByCode(code)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Aplicación no encontrada"));
  }

  private AppResponse toResponse(App app) {
    return new AppResponse(
        app.getId(),
        app.getCode(),
        app.getName(),
        app.getDescription(),
        app.getAccessTokenFormat().name());
  }

  private ClientResponse toResponse(Client client) {
    return new ClientResponse(
        client.getClientId(),
        client.getApp() != null ? client.getApp().getCode() : null,
        client.isConfidential(),
        client.isRequirePkce(),
        client.getAccessTokenTtl(),
        client.getIdTokenTtl(),
        client.getRefreshTokenTtl(),
        client.isRequireMfa(),
        client.getMfaMethod(),
        client.getRedirectUris().stream().map(ClientRedirectUri::getUri).toList(),
        client.getPostLogoutRedirectUris().stream()
            .map(ClientPostLogoutRedirectUri::getUri)
            .toList(),
        client.getAllowedScopes().stream().map(ClientScope::getScope).toList(),
        client.getAllowedGrantTypes().stream().map(ClientGrantType::getGrantType).toList(),
        client.getAccessTokenFormat().name(),
        client.getBackchannelLogoutUri(),
        client.isBackchannelLogoutSessionRequired(),
        currentAuthMethod(client).value(),
        client.getTokenEndpointAuthSigningAlg(),
        client.getClientJwks(),
        client.getSubjectType().name().toLowerCase(Locale.ROOT),
        client.getSectorIdentifierUri(),
        client.isSubjectIdentifierIssued(),
        client.getIdTokenSignedResponseAlg(),
        client.getAllowedClaims() == null
            ? List.of()
            : client.getAllowedClaims().stream().sorted().toList());
  }

  private String requireAvailableIdTokenAlgorithm(String value) {
    final String algorithm;
    try {
      algorithm = idTokenSigningAlgorithms.normalize(value);
    } catch (IllegalArgumentException ex) {
      throw badClient("id_token_signed_response_alg no está soportado");
    }
    if (!idTokenSigningAlgorithms.available(algorithm))
      throw new ResponseStatusException(
          HttpStatus.SERVICE_UNAVAILABLE,
          "No hay una clave publicada y utilizable para " + algorithm);
    return algorithm;
  }

  private Set<String> validateAllowedClaims(List<String> claims) {
    try {
      return new java.util.LinkedHashSet<>(OidcClaimsRequest.validateAllowedClaims(claims));
    } catch (IllegalArgumentException ex) {
      throw badClient("allowedClaims contiene claims OIDC no soportados o duplicados");
    }
  }

  private void validatePairwiseRegistration(Client client) {
    try {
      pairwiseSubjects.validateRegistration(client);
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage());
    } catch (IllegalStateException ex) {
      throw new ResponseStatusException(
          HttpStatus.SERVICE_UNAVAILABLE, "La política pairwise no está habilitada", ex);
    }
  }

  private String pairwiseSectorIdentifier(Client client) {
    try {
      return pairwiseSubjects.sectorIdentifier(client);
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage());
    }
  }

  private void validateStoredPairwiseRegistration(Client client) {
    try {
      pairwiseSubjects.validateStoredRegistration(client);
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage());
    } catch (IllegalStateException ex) {
      throw new ResponseStatusException(
          HttpStatus.SERVICE_UNAVAILABLE, "La política pairwise no está habilitada", ex);
    }
  }

  private SubjectType parseSubjectType(String value, SubjectType defaultValue) {
    if (!StringUtils.hasText(value)) return defaultValue;
    try {
      return SubjectType.valueOf(value.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "subjectType debe ser public o pairwise");
    }
  }

  private static Set<String> redirectUris(Client client) {
    return client.getRedirectUris().stream()
        .map(ClientRedirectUri::getUri)
        .collect(java.util.stream.Collectors.toSet());
  }

  private ClientAuthMethod createAuthMethod(String requested, boolean confidential) {
    ClientAuthMethod method =
        StringUtils.hasText(requested)
            ? parseAuthMethod(requested)
            : confidential ? ClientAuthMethod.CLIENT_SECRET_BASIC : ClientAuthMethod.NONE;
    if ((method != ClientAuthMethod.NONE) != confidential)
      throw badClient("confidential no coincide con tokenEndpointAuthMethod");
    return method;
  }

  private ClientAuthMethod updateAuthMethod(
      String requested, Boolean confidential, ClientAuthMethod current) {
    if (StringUtils.hasText(requested)) return parseAuthMethod(requested);
    if (Boolean.FALSE.equals(confidential)) return ClientAuthMethod.NONE;
    if (Boolean.TRUE.equals(confidential) && current == ClientAuthMethod.NONE)
      return ClientAuthMethod.CLIENT_SECRET_BASIC;
    return current;
  }

  private ClientAuthMethod currentAuthMethod(Client client) {
    String value = client.getTokenEndpointAuthMethod();
    if (value == null)
      return client.isConfidential()
          ? ClientAuthMethod.CLIENT_SECRET_BASIC
          : ClientAuthMethod.NONE;
    return parseAuthMethod(value);
  }

  private ClientAuthMethod parseAuthMethod(String value) {
    try {
      return ClientAuthMethod.fromValue(value);
    } catch (IllegalArgumentException ex) {
      throw badClient("tokenEndpointAuthMethod no soportado");
    }
  }

  private String normalizeSigningAlgorithm(String value) {
    String algorithm = StringUtils.hasText(value) ? value.trim() : "RS256";
    if (!ClientJwksValidator.supportedAlgorithm(algorithm))
      throw badClient("tokenEndpointAuthSigningAlg debe ser RS256, PS256 o ES256");
    return algorithm;
  }

  private String validateClientJwks(String keys, String algorithm) {
    try {
      return clientJwksValidator.validateAndNormalize(keys, algorithm);
    } catch (IllegalArgumentException ex) {
      throw badClient("El JWK Set público de cliente no es válido");
    }
  }

  private ResponseStatusException badClient(String message) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
  }

  private void replaceRedirectUris(Client client, List<String> uris) {
    client.getRedirectUris().clear();
    for (String uri : safeList(uris)) {
      if (!StringUtils.hasText(uri)) {
        continue;
      }
      ClientRedirectUri cr = new ClientRedirectUri();
      cr.setClient(client);
      if (!OAuthUris.isSafeRedirect(uri))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "redirect_uri inválido");
      cr.setUri(uri);
      client.getRedirectUris().add(cr);
    }
  }

  private void replacePostLogoutUris(Client client, List<String> uris) {
    client.getPostLogoutRedirectUris().clear();
    for (String uri : safeList(uris)) {
      if (!StringUtils.hasText(uri)) {
        continue;
      }
      ClientPostLogoutRedirectUri pl = new ClientPostLogoutRedirectUri();
      pl.setClient(client);
      if (!OAuthUris.isSafeRedirect(uri))
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "post_logout_redirect_uri inválido");
      pl.setUri(uri);
      client.getPostLogoutRedirectUris().add(pl);
    }
  }

  private void replaceScopes(Client client, List<String> scopes) {
    client.getAllowedScopes().clear();
    for (String scope : safeList(scopes)) {
      if (!StringUtils.hasText(scope)) {
        continue;
      }
      ClientScope cs = new ClientScope();
      cs.setClient(client);
      if (!scope.matches("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,100}"))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scope inválido");
      cs.setScope(scope);
      client.getAllowedScopes().add(cs);
    }
  }

  private void replaceGrantTypes(Client client, List<String> grants) {
    client.getAllowedGrantTypes().clear();
    Set<String> unique = new java.util.HashSet<>();
    for (String grant : safeList(grants)) {
      if (!StringUtils.hasText(grant)) {
        continue;
      }
      if (!unique.add(grant))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "grant_type duplicado");
      ClientGrantType gt = new ClientGrantType();
      gt.setClient(client);
      if (!Set.of(
              "authorization_code",
              "refresh_token",
              "client_credentials",
              TokenService.TOKEN_EXCHANGE_GRANT,
              DeviceGrantService.GRANT)
          .contains(grant))
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "grant_type no soportado");
      gt.setGrantType(grant);
      client.getAllowedGrantTypes().add(gt);
    }
  }

  private List<String> safeList(List<String> input) {
    if (input == null) {
      return List.of();
    }
    List<String> cleaned = new ArrayList<>();
    for (String v : input) {
      if (v == null) continue;
      cleaned.add(v);
    }
    return cleaned;
  }

  private void validateClient(Client client) {
    if (client.getBackchannelLogoutUri() != null) {
      try {
        backchannelPolicy.validate(client.getBackchannelLogoutUri());
      } catch (IllegalArgumentException ex) {
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "Destino backchannel no permitido");
      }
    } else if (client.isBackchannelLogoutSessionRequired()) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Backchannel requiere URI registrada");
    }
    if (client.getAccessTokenTtl() < 1
        || client.getAccessTokenTtl() > 86400
        || client.getIdTokenTtl() < 1
        || client.getIdTokenTtl() > 86400
        || client.getRefreshTokenTtl() < 1
        || client.getRefreshTokenTtl() > 7_776_000) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "TTL fuera del límite (access/id: 1 día; refresh: 90 días)");
    }
    if (client.getMfaMethod() != null
        && !Set.of("NONE", "EMAIL_CODE", "COORDINATE_CARD").contains(client.getMfaMethod())) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "mfa_method no soportado");
    }
    if (client.isRequireMfa() && "NONE".equals(client.getMfaMethod()))
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "MFA requerido incompatible con NONE");
    if (client.getAllowedGrantTypes().stream()
            .anyMatch(
                g ->
                    "client_credentials".equals(g.getGrantType())
                        || TokenService.TOKEN_EXCHANGE_GRANT.equals(g.getGrantType()))
        && (!client.isConfidential() || !StringUtils.hasText(client.getClientSecretHash()))) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST,
          "client_credentials y el intercambio de tokens requieren un cliente confidencial con secreto");
    }
    if (client.getAllowedGrantTypes().stream()
            .anyMatch(g -> "authorization_code".equals(g.getGrantType()))
        && (client.getRedirectUris().isEmpty()
            || client.getAllowedScopes().stream().noneMatch(s -> "openid".equals(s.getScope())))) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Authorization Code requiere redirects y scope openid");
    }
  }

  private long defaultLong(Long value, long defaultValue) {
    return value == null ? defaultValue : value;
  }

  private String trimToNull(String value) {
    if (!StringUtils.hasText(value)) {
      return null;
    }
    String trimmed = value.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }
}
