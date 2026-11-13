package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.*;
import es.construk.authserver.jpa.entity.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;

class AdminAudienceCoverageTest extends AdminServiceFixture {
  @InjectMocks AdminAudienceService service;

  @Test
  void audienceLifecycleAndConflicts() {
    var created =
        service.createAudience("APP", new AudienceCreateRequest(" AUD ", " description "));
    assertEquals("AUD", created.aud());
    assertEquals("description", created.description());
    var resource =
        service.createAudience(
            "APP", new AudienceCreateRequest("https://api.example.test/orders", null));
    assertEquals("https://api.example.test/orders", resource.aud());
    when(audiences.findByApp_Code("APP")).thenReturn(List.of(audience));
    assertEquals(1, service.listAudiences("APP").size());
    assertNull(
        service.updateAudience("APP", 2L, new AudienceCreateRequest("AUD", null)).description());
    assertNull(
        service.updateAudience("APP", 2L, new AudienceCreateRequest("NEW", " ")).description());
    when(audiences.findByAud("NEW")).thenReturn(Optional.of(audience));
    status(409, () -> service.createAudience("APP", new AudienceCreateRequest("NEW", null)));
    audience.setAud("OLD");
    assertEquals(
        "NEW", service.updateAudience("APP", 2L, new AudienceCreateRequest("NEW", "ok")).aud());
    Audience other = new Audience();
    other.setId(9L);
    when(audiences.findByAud("CONFLICT")).thenReturn(Optional.of(other));
    status(
        409, () -> service.updateAudience("APP", 2L, new AudienceCreateRequest("CONFLICT", null)));
    when(policies.existsByAudience_Id(2L)).thenReturn(true);
    status(409, () -> service.deleteAudience("APP", 2L));
    when(policies.existsByAudience_Id(2L)).thenReturn(false);
    when(bindings.existsByIdAudId(2L)).thenReturn(true);
    status(409, () -> service.deleteAudience("APP", 2L));
    when(bindings.existsByIdAudId(2L)).thenReturn(false);
    service.deleteAudience("APP", 2L);
    verify(audiences).delete(audience);
    status(404, () -> service.listAudiences("missing"));
  }

  @Test
  void policiesValidateMethodsAndPaths() {
    for (String method : Arrays.asList(null, "INVALID"))
      status(
          400,
          () ->
              service.createEndpointPolicy(
                  "APP", 2L, new EndpointPolicyUpsertRequest(method, "/ok", null, null)));
    for (String path : Arrays.asList(null, "relative", "/" + "x".repeat(256), "/bad\n", "/{broken"))
      status(
          400,
          () ->
              service.createEndpointPolicy(
                  "APP", 2L, new EndpointPolicyUpsertRequest("GET", path, null, null)));
    for (Boolean enabled : Arrays.asList(null, false, true)) {
      var result =
          service.createEndpointPolicy(
              "APP",
              2L,
              new EndpointPolicyUpsertRequest(" get ", "/api/**", " description ", enabled));
      assertEquals(enabled == null || enabled, result.enabled());
      assertEquals("GET", result.httpMethod());
    }
    EndpointPolicy p = policy();
    when(policies.findByAudience_IdAndHttpMethodAndPathPattern(2L, HttpMethodPolicy.GET, "/api/**"))
        .thenReturn(Optional.of(p));
    status(
        409,
        () ->
            service.createEndpointPolicy(
                "APP", 2L, new EndpointPolicyUpsertRequest("GET", "/api/**", null, true)));
    when(policies.findByIdWithAudience(3L)).thenReturn(Optional.of(p));
    assertNull(
        service
            .updateEndpointPolicy(
                "APP", 2L, 3L, new EndpointPolicyUpsertRequest("GET", "/api/**", null, null))
            .description());
    assertFalse(
        service
            .updateEndpointPolicy(
                "APP", 2L, 3L, new EndpointPolicyUpsertRequest("POST", "/other", " ", false))
            .enabled());
    when(policies.findByAudience_IdAndHttpMethodAndPathPattern(2L, HttpMethodPolicy.GET, "/api/**"))
        .thenReturn(Optional.of(p));
    assertTrue(
        service
            .updateEndpointPolicy(
                "APP", 2L, 3L, new EndpointPolicyUpsertRequest("GET", "/api/**", "ok", true))
            .enabled());
    EndpointPolicy duplicate = policy();
    duplicate.setId(7L);
    when(policies.findByAudience_IdAndHttpMethodAndPathPattern(2L, HttpMethodPolicy.POST, "/new"))
        .thenReturn(Optional.of(duplicate));
    status(
        409,
        () ->
            service.updateEndpointPolicy(
                "APP", 2L, 3L, new EndpointPolicyUpsertRequest("POST", "/new", null, null)));
    when(policies.findByAudienceIdWithRoles(2L)).thenReturn(List.of(p));
    assertEquals(1, service.listEndpointPolicies("APP", 2L).size());
    RolePermission permission = new RolePermission();
    permission.setRole(role(4L, "reader"));
    p.setRolePermissions(new HashSet<>(List.of(permission)));
    assertEquals(List.of("reader"), service.listEndpointPolicies("APP", 2L).getFirst().roles());
    p.setRolePermissions(null);
    assertTrue(service.listEndpointPolicies("APP", 2L).getFirst().roles().isEmpty());
    service.deleteEndpointPolicy("APP", 2L, 3L);
    verify(permissions).deleteByEndpointPolicy_Id(3L);
    status(
        404,
        () ->
            service.updateEndpointPolicy(
                "APP", 2L, 99L, new EndpointPolicyUpsertRequest("GET", "/", null, null)));
    status(404, () -> service.deleteEndpointPolicy("APP", 2L, 99L));
    Audience other = new Audience();
    other.setId(5L);
    p.setAudience(other);
    status(
        404,
        () ->
            service.updateEndpointPolicy(
                "APP", 2L, 3L, new EndpointPolicyUpsertRequest("GET", "/", null, null)));
    status(404, () -> service.deleteEndpointPolicy("APP", 2L, 3L));
  }

  @Test
  void roleAssignmentsAddKeepAndRemoveWithoutCrossApplicationAccess() {
    EndpointPolicy p = policy();
    when(policies.findByIdWithAudience(3L)).thenReturn(Optional.of(p));
    Role reader = role(4L, "reader");
    when(roles.findByAppCodeAndName("APP", "reader")).thenReturn(Optional.of(reader));
    var result =
        service.setEndpointPolicyRoles(
            "APP",
            3L,
            new EndpointPolicyRolesRequest(Arrays.asList(null, " ", " reader ", "reader")));
    assertEquals(List.of("reader"), result.roles());
    verify(permissions).saveAll(argThat(list -> ((List<?>) list).size() == 1));
    RolePermission rp = new RolePermission();
    rp.setId(new RolePermissionId(4L, 3L));
    rp.setRole(reader);
    when(permissions.findByEndpointPolicy_Id(3L)).thenReturn(List.of(rp));
    assertEquals(
        List.of("reader"),
        service
            .setEndpointPolicyRoles("APP", 3L, new EndpointPolicyRolesRequest(List.of("reader")))
            .roles());
    assertTrue(
        service
            .setEndpointPolicyRoles("APP", 3L, new EndpointPolicyRolesRequest(null))
            .roles()
            .isEmpty());
    verify(permissions).deleteAll(List.of(rp));
    status(
        404,
        () ->
            service.setEndpointPolicyRoles(
                "APP", 3L, new EndpointPolicyRolesRequest(List.of("unknown"))));
    status(
        404,
        () ->
            service.setEndpointPolicyRoles("OTHER", 3L, new EndpointPolicyRolesRequest(List.of())));
    audience.setApp(null);
    status(
        404,
        () -> service.setEndpointPolicyRoles("APP", 3L, new EndpointPolicyRolesRequest(List.of())));
    status(
        404,
        () ->
            service.setEndpointPolicyRoles("APP", 99L, new EndpointPolicyRolesRequest(List.of())));
  }

  @Test
  void clientAudienceAssignmentsAndIsolation() {
    assertNull(service.clientAudience("APP", "client"));
    assertNull(service.setClientAudience("APP", "client", null));
    assertNull(service.setClientAudience("APP", "client", new ClientAudienceUpdateRequest(null)));
    assertTrue(service.setClientAudiences("APP", "client", null).isEmpty());
    assertTrue(client.isAudiencePolicyConfigured());
    assertTrue(
        service
            .setClientAudiences("APP", "client", new ClientAudiencesUpdateRequest(null))
            .isEmpty());
    assertEquals(
        "AUD",
        service.setClientAudience("APP", "client", new ClientAudienceUpdateRequest(2L)).aud());
    assertEquals(
        1,
        service
            .setClientAudiences("APP", "client", new ClientAudiencesUpdateRequest(List.of(2L, 2L)))
            .size());
    status(
        404,
        () ->
            service.setClientAudiences(
                "APP", "client", new ClientAudiencesUpdateRequest(List.of(2L, 9L))));
    ClientAudience ca = new ClientAudience();
    ca.setAudience(audience);
    when(bindings.findByClientIdWithAudience("client")).thenReturn(List.of(ca));
    assertEquals("AUD", service.clientAudience("APP", "client").aud());
    for (App wrong : Arrays.asList(null, app(9L, null), app(9L, "OTHER"))) {
      client.setApp(wrong);
      status(404, () -> service.clientAudience("APP", "client"));
      audience.setApp(wrong);
      status(404, () -> service.listEndpointPolicies("APP", 2L));
    }
    status(404, () -> service.clientAudience("APP", "missing"));
    status(404, () -> service.listEndpointPolicies("APP", 99L));
  }
}
