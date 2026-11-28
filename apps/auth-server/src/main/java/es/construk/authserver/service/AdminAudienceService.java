package es.construk.authserver.service;

import es.construk.authserver.data.request.AudienceCreateRequest;
import es.construk.authserver.data.request.ClientAudienceUpdateRequest;
import es.construk.authserver.data.request.ClientAudiencesUpdateRequest;
import es.construk.authserver.data.request.EndpointPolicyRolesRequest;
import es.construk.authserver.data.request.EndpointPolicyUpsertRequest;
import es.construk.authserver.data.response.AudienceResponse;
import es.construk.authserver.data.response.EndpointPolicyResponse;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import java.util.*;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.pattern.PathPatternParser;

@Service
@RequiredArgsConstructor
public class AdminAudienceService {

  private final AudienceRepository audienceRepository;
  private final AppRepository appRepository;
  private final EndpointPolicyRepository endpointPolicyRepository;
  private final RoleRepository roleRepository;
  private final RolePermissionRepository rolePermissionRepository;
  private final ClientRepository clientRepository;
  private final ClientAudienceRepository clientAudienceRepository;
  private final AuditLogService auditLogService;
  private final AppManagementAccessService appManagementAccessService;
  private final es.construk.authserver.config.OidcProperties oidc;

  /**
   * P2.18: the machine audience of an app ({@code <machine>:<APP>}, DA-10) is reserved. No app may
   * create or rename an audience into another app's machine audience, which would let its clients
   * obtain tokens for that app's administration API.
   */
  private void requireOwnMachineAudience(String appCode, String aud) {
    String prefix = oidc.getMachineAudience() + ":";
    if (aud.regionMatches(true, 0, prefix, 0, prefix.length()) && !aud.equals(prefix + appCode))
      throw new ResponseStatusException(
          HttpStatus.UNPROCESSABLE_ENTITY,
          "La audiencia " + prefix + "… está reservada a la API de máquina de cada aplicación");
    // P2.27: likewise for the account API, so no app reaches another app's people.
    String account = oidc.getAccountAudience() + ":";
    if (aud.regionMatches(true, 0, account, 0, account.length()) && !aud.equals(account + appCode))
      throw new ResponseStatusException(
          HttpStatus.UNPROCESSABLE_ENTITY,
          "La audiencia " + account + "… está reservada a la API de cuenta de cada aplicación");
  }

  @Transactional(readOnly = true)
  public List<AudienceResponse> listAudiences(String appCode) {
    appManagementAccessService.requireCanManageApp(appCode);
    findApp(appCode);
    return audienceRepository.findByApp_Code(appCode).stream()
        .map(a -> new AudienceResponse(a.getId(), appCode, a.getAud(), a.getDescription()))
        .toList();
  }

  @Transactional
  public AudienceResponse createAudience(String appCode, AudienceCreateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    App app = findApp(appCode);
    String aud = req.aud().trim();
    requireOwnMachineAudience(appCode, aud);
    audienceRepository
        .findByAud(aud)
        .ifPresent(
            a -> {
              throw new ResponseStatusException(HttpStatus.CONFLICT, "La audiencia ya existe");
            });

    Audience audience = new Audience();
    audience.setApp(app);
    audience.setAud(aud);
    audience.setDescription(trimToNull(req.description()));
    Audience saved = audienceRepository.save(audience);
    auditLogService.record("CREATE_AUD", "AUD", saved.getAud(), appCode, null);
    return new AudienceResponse(saved.getId(), appCode, saved.getAud(), saved.getDescription());
  }

  @Transactional
  public AudienceResponse updateAudience(
      String appCode, Long audienceId, AudienceCreateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    Audience audience = findAudienceInApp(appCode, audienceId);
    String oldAud = audience.getAud();
    String newAud = req.aud().trim();

    if (!newAud.equals(oldAud)) {
      requireOwnMachineAudience(appCode, newAud);
      audienceRepository
          .findByAud(newAud)
          .ifPresent(
              a -> {
                if (!a.getId().equals(audience.getId())) {
                  throw new ResponseStatusException(HttpStatus.CONFLICT, "La audiencia ya existe");
                }
              });
    }

    audience.setAud(newAud);
    audience.setDescription(trimToNull(req.description()));
    Audience saved = audienceRepository.save(audience);
    auditLogService.record(
        "UPDATE_AUD",
        "AUD",
        saved.getAud(),
        appCode,
        String.format("from=%s,to=%s", oldAud, newAud));
    return new AudienceResponse(saved.getId(), appCode, saved.getAud(), saved.getDescription());
  }

  @Transactional
  public void deleteAudience(String appCode, Long audienceId) {
    appManagementAccessService.requireCanManageApp(appCode);
    Audience audience = findAudienceInApp(appCode, audienceId);

    if (endpointPolicyRepository.existsByAudience_Id(audienceId)) {
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Audiencia en uso por endpoint policies");
    }
    if (clientAudienceRepository.existsByIdAudId(audienceId)) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "Audiencia en uso por clientes");
    }

    audienceRepository.delete(audience);
    auditLogService.record("DELETE_AUD", "AUD", audience.getAud(), appCode, null);
  }

  @Transactional(readOnly = true)
  public List<EndpointPolicyResponse> listEndpointPolicies(String appCode, Long audienceId) {
    appManagementAccessService.requireCanManageApp(appCode);
    Audience audience = findAudienceInApp(appCode, audienceId);
    return endpointPolicyRepository.findByAudienceIdWithRoles(audience.getId()).stream()
        .map(this::toResponse)
        .toList();
  }

  @Transactional
  public EndpointPolicyResponse createEndpointPolicy(
      String appCode, Long audienceId, EndpointPolicyUpsertRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    Audience audience = findAudienceInApp(appCode, audienceId);
    HttpMethodPolicy method = parseHttpMethod(req.httpMethod());
    String path = validatePath(req.pathPattern());

    endpointPolicyRepository
        .findByAudience_IdAndHttpMethodAndPathPattern(audience.getId(), method, path)
        .ifPresent(
            ep -> {
              throw new ResponseStatusException(
                  HttpStatus.CONFLICT, "La policy ya existe en la audience");
            });

    EndpointPolicy ep = new EndpointPolicy();
    ep.setAudience(audience);
    ep.setHttpMethod(method);
    ep.setPathPattern(path);
    ep.setDescription(trimToNull(req.description()));
    ep.setEnabled(req.enabled() == null || req.enabled());
    EndpointPolicy saved = endpointPolicyRepository.save(ep);
    auditLogService.record(
        "CREATE_ENDPOINT_POLICY", "ENDPOINT_POLICY", String.valueOf(saved.getId()), appCode, null);
    return toResponse(saved);
  }

  @Transactional
  public EndpointPolicyResponse updateEndpointPolicy(
      String appCode, Long audienceId, Long endpointPolicyId, EndpointPolicyUpsertRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    Audience audience = findAudienceInApp(appCode, audienceId);
    EndpointPolicy ep =
        endpointPolicyRepository
            .findByIdWithAudience(endpointPolicyId)
            .orElseThrow(
                () ->
                    new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Endpoint policy no encontrada"));

    if (!ep.getAudience().getId().equals(audience.getId())) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Endpoint policy no encontrada");
    }

    HttpMethodPolicy method = parseHttpMethod(req.httpMethod());
    String path = validatePath(req.pathPattern());

    if (method != ep.getHttpMethod() || !path.equals(ep.getPathPattern())) {
      endpointPolicyRepository
          .findByAudience_IdAndHttpMethodAndPathPattern(audience.getId(), method, path)
          .ifPresent(
              existing -> {
                if (!existing.getId().equals(ep.getId())) {
                  throw new ResponseStatusException(
                      HttpStatus.CONFLICT, "La policy ya existe en la audience");
                }
              });
    }

    ep.setHttpMethod(method);
    ep.setPathPattern(path);
    if (req.description() != null) {
      ep.setDescription(trimToNull(req.description()));
    }
    if (req.enabled() != null) {
      ep.setEnabled(req.enabled());
    }
    EndpointPolicy saved = endpointPolicyRepository.save(ep);
    auditLogService.record(
        "UPDATE_ENDPOINT_POLICY", "ENDPOINT_POLICY", String.valueOf(saved.getId()), appCode, null);
    return toResponse(saved);
  }

  @Transactional
  public void deleteEndpointPolicy(String appCode, Long audienceId, Long endpointPolicyId) {
    Audience audience = findAudienceInApp(appCode, audienceId);
    EndpointPolicy ep =
        endpointPolicyRepository
            .findByIdWithAudience(endpointPolicyId)
            .orElseThrow(
                () ->
                    new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Endpoint policy no encontrada"));

    if (!ep.getAudience().getId().equals(audience.getId())) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Endpoint policy no encontrada");
    }

    rolePermissionRepository.deleteByEndpointPolicy_Id(endpointPolicyId);
    endpointPolicyRepository.delete(ep);
    auditLogService.record(
        "DELETE_ENDPOINT_POLICY",
        "ENDPOINT_POLICY",
        String.valueOf(endpointPolicyId),
        appCode,
        null);
  }

  @Transactional
  public EndpointPolicyResponse setEndpointPolicyRoles(
      String appCode, Long endpointPolicyId, EndpointPolicyRolesRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    EndpointPolicy ep =
        endpointPolicyRepository
            .findByIdWithAudience(endpointPolicyId)
            .orElseThrow(
                () ->
                    new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Endpoint policy no encontrada"));

    String epAppCode =
        ep.getAudience().getApp() != null ? ep.getAudience().getApp().getCode() : null;
    if (!appCode.equals(epAppCode)) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Endpoint policy no encontrada");
    }

    LinkedHashSet<String> roleNames = new LinkedHashSet<>();
    for (String r : safeList(req.roles())) {
      if (r == null) continue;
      String name = r.trim();
      if (!name.isBlank()) {
        roleNames.add(name);
      }
    }

    List<Role> roles = new ArrayList<>();
    for (String name : roleNames) {
      Role role =
          roleRepository
              .findByAppCodeAndName(appCode, name)
              .orElseThrow(
                  () ->
                      new ResponseStatusException(
                          HttpStatus.NOT_FOUND, "Rol no encontrado: " + name));
      roles.add(role);
    }

    Set<Long> desiredRoleIds = new HashSet<>(roles.size());
    for (Role r : roles) desiredRoleIds.add(r.getId());

    List<RolePermission> existing =
        rolePermissionRepository.findByEndpointPolicy_Id(endpointPolicyId);
    List<RolePermission> toRemove =
        existing.stream().filter(rp -> !desiredRoleIds.contains(rp.getId().getRoleId())).toList();
    if (!toRemove.isEmpty()) {
      rolePermissionRepository.deleteAll(toRemove);
    }

    Set<Long> existingRoleIds = new HashSet<>(existing.size());
    for (RolePermission rp : existing) existingRoleIds.add(rp.getId().getRoleId());

    List<RolePermission> toAdd = new ArrayList<>();
    for (Role role : roles) {
      if (existingRoleIds.contains(role.getId())) {
        continue;
      }
      RolePermission rp = new RolePermission();
      rp.setId(new RolePermissionId(role.getId(), endpointPolicyId));
      rp.setRole(role);
      rp.setEndpointPolicy(ep);
      toAdd.add(rp);
    }
    if (!toAdd.isEmpty()) {
      rolePermissionRepository.saveAll(toAdd);
    }

    auditLogService.record(
        "UPDATE_ROLE_PERMISSION",
        "ENDPOINT_POLICY",
        String.valueOf(endpointPolicyId),
        appCode,
        null);
    return new EndpointPolicyResponse(
        ep.getId(),
        ep.getAudience().getId(),
        ep.getHttpMethod().name(),
        ep.getPathPattern(),
        ep.getDescription(),
        ep.isEnabled(),
        List.copyOf(roleNames));
  }

  @Transactional(readOnly = true)
  public AudienceResponse clientAudience(String appCode, String clientId) {
    appManagementAccessService.requireCanManageApp(appCode);
    List<AudienceResponse> list = clientAudiences(appCode, clientId);
    return list.isEmpty() ? null : list.get(0);
  }

  @Transactional
  public AudienceResponse setClientAudience(
      String appCode, String clientId, ClientAudienceUpdateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    List<Long> ids =
        (req == null || req.audienceId() == null) ? List.of() : List.of(req.audienceId());
    List<AudienceResponse> updated =
        setClientAudiences(appCode, clientId, new ClientAudiencesUpdateRequest(ids));
    return updated.isEmpty() ? null : updated.get(0);
  }

  @Transactional(readOnly = true)
  public List<AudienceResponse> clientAudiences(String appCode, String clientId) {
    appManagementAccessService.requireCanManageApp(appCode);
    Client client = findClientInApp(appCode, clientId);
    return clientAudienceRepository.findByClientIdWithAudience(client.getClientId()).stream()
        .map(
            ca -> {
              Audience a = ca.getAudience();
              return new AudienceResponse(a.getId(), appCode, a.getAud(), a.getDescription());
            })
        .toList();
  }

  @Transactional
  public List<AudienceResponse> setClientAudiences(
      String appCode, String clientId, ClientAudiencesUpdateRequest req) {
    appManagementAccessService.requireCanManageApp(appCode);
    List<Long> ids = req == null || req.audienceIds() == null ? List.of() : req.audienceIds();
    List<Audience> audiences =
        ids.stream().distinct().map(id -> findAudienceInApp(appCode, id)).toList();

    Client client = findClientInAppForUpdate(appCode, clientId);
    client.setAudiencePolicyConfigured(true);
    clientRepository.save(client);
    clientAudienceRepository.deleteByIdClientId(client.getClientId());

    if (ids.isEmpty()) {
      auditLogService.record(
          "UPDATE_CLIENT_AUDIENCES", "CLIENT", clientId, appCode, "audiences=[]");
      return List.of();
    }

    for (Audience audience : audiences) {
      ClientAudience ca = new ClientAudience();
      ca.setId(new ClientAudienceId(client.getClientId(), audience.getId()));
      ca.setClient(client);
      ca.setAudience(audience);
      clientAudienceRepository.save(ca);
    }

    List<AudienceResponse> response =
        audiences.stream()
            .map(a -> new AudienceResponse(a.getId(), appCode, a.getAud(), a.getDescription()))
            .toList();

    String audValues =
        audiences.stream().map(Audience::getAud).sorted().reduce((a, b) -> a + "," + b).orElse("");
    auditLogService.record("UPDATE_CLIENT_AUDIENCES", "CLIENT", clientId, appCode, audValues);
    return response;
  }

  private EndpointPolicyResponse toResponse(EndpointPolicy ep) {
    List<String> roles =
        ep.getRolePermissions() == null
            ? List.of()
            : ep.getRolePermissions().stream()
                .map(rp -> rp.getRole().getName())
                .filter(Objects::nonNull)
                .sorted()
                .toList();
    return new EndpointPolicyResponse(
        ep.getId(),
        ep.getAudience().getId(),
        ep.getHttpMethod().name(),
        ep.getPathPattern(),
        ep.getDescription(),
        ep.isEnabled(),
        roles);
  }

  private Audience findAudienceInApp(String appCode, Long audienceId) {
    Audience audience =
        audienceRepository
            .findById(audienceId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Audiencia no encontrada"));
    if (audience.getApp() == null
        || audience.getApp().getCode() == null
        || !appCode.equals(audience.getApp().getCode())) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Audiencia no encontrada");
    }
    return audience;
  }

  private Client findClientInApp(String appCode, String clientId) {
    Client client =
        clientRepository
            .findById(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    if (client.getApp() == null
        || client.getApp().getCode() == null
        || !appCode.equals(client.getApp().getCode())) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado");
    }
    return client;
  }

  private Client findClientInAppForUpdate(String appCode, String clientId) {
    Client client =
        clientRepository
            .findByClientIdForUpdate(clientId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado"));
    if (client.getApp() == null
        || client.getApp().getCode() == null
        || !appCode.equals(client.getApp().getCode())) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cliente no encontrado");
    }
    return client;
  }

  private App findApp(String code) {
    return appRepository
        .findByCode(code)
        .orElseThrow(
            () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "AplicaciИn no encontrada"));
  }

  private static String trimToNull(String s) {
    if (s == null) return null;
    String t = s.trim();
    return t.isBlank() ? null : t;
  }

  private static <T> List<T> safeList(List<T> list) {
    return list == null ? List.of() : list;
  }

  private static HttpMethodPolicy parseHttpMethod(String value) {
    if (value == null) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "http_method requerido");
    }
    try {
      return HttpMethodPolicy.valueOf(value.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "http_method invalido");
    }
  }

  private static String validatePath(String input) {
    if (input == null
        || !input.startsWith("/")
        || input.length() > 255
        || input.chars().anyMatch(Character::isISOControl)) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "path_pattern inválido");
    }
    try {
      PathPatternParser.defaultInstance.parse(input);
    } catch (IllegalArgumentException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "path_pattern inválido");
    }
    return input;
  }
}
