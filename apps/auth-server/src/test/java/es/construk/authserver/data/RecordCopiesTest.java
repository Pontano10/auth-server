package es.construk.authserver.data;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import es.construk.authserver.data.config.ConfigDocument;
import es.construk.authserver.data.config.ConfigDocument.AppConfig;
import es.construk.authserver.data.config.ConfigDocument.AudienceConfig;
import es.construk.authserver.data.config.ConfigDocument.ClientConfig;
import es.construk.authserver.data.config.ConfigDocument.EndpointConfig;
import es.construk.authserver.data.config.ConfigImportRequest;
import es.construk.authserver.data.config.ConfigImportResult;
import es.construk.authserver.data.request.ClientCreateRequest;
import es.construk.authserver.data.request.ClientUpdateRequest;
import es.construk.authserver.data.response.ClientResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RecordCopiesTest {
  @Test
  void configDocumentCopiesCollectionsAtEveryLevel() {
    var roles = new ArrayList<>(List.of("reader"));
    var endpointRoles = new ArrayList<>(List.of("reader"));
    var endpoints =
        new ArrayList<>(List.of(new EndpointConfig("GET", "/api", null, true, endpointRoles)));
    var audienceList = new ArrayList<>(List.of(new AudienceConfig("api", null, endpoints)));
    var clientCollections = newLists();
    var client = clientConfig(clientCollections);
    var clients = new ArrayList<>(List.of(client));
    var app = new AppConfig("app", "App", null, "OPAQUE", roles, audienceList, clients);
    var apps = new ArrayList<>(List.of(app));
    var document = new ConfigDocument(ConfigDocument.FORMATO, Instant.EPOCH, apps);

    roles.add("admin");
    endpointRoles.clear();
    endpoints.clear();
    audienceList.clear();
    clientCollections.redirects().clear();
    clientCollections.logout().clear();
    clientCollections.scopes().clear();
    clientCollections.grants().clear();
    clientCollections.claims().clear();
    clientCollections.audiences().clear();
    clients.clear();
    apps.clear();

    assertEquals(List.of("reader"), document.apps().get(0).roles());
    assertEquals(List.of("reader"), document.apps().get(0).audiences().get(0).endpoints().get(0).roles());
    assertEquals(1, document.apps().get(0).audiences().get(0).endpoints().size());
    var copiedClient = document.apps().get(0).clients().get(0);
    assertEquals(List.of("https://client.test/callback"), copiedClient.redirectUris());
    assertEquals(List.of("https://client.test/logout"), copiedClient.postLogoutRedirectUris());
    assertEquals(List.of("openid"), copiedClient.scopes());
    assertEquals(List.of("authorization_code"), copiedClient.grantTypes());
    assertEquals(List.of("sub"), copiedClient.allowedClaims());
    assertEquals(List.of("api"), copiedClient.audiences());
    assertThrows(UnsupportedOperationException.class, () -> document.apps().clear());
    assertThrows(UnsupportedOperationException.class, () -> document.apps().get(0).roles().clear());
    assertThrows(
        UnsupportedOperationException.class,
        () -> document.apps().get(0).audiences().get(0).endpoints().clear());
    assertThrows(UnsupportedOperationException.class, copiedClient.redirectUris()::clear);
    assertThrows(UnsupportedOperationException.class, copiedClient.postLogoutRedirectUris()::clear);
    assertThrows(UnsupportedOperationException.class, copiedClient.scopes()::clear);
    assertThrows(UnsupportedOperationException.class, copiedClient.grantTypes()::clear);
    assertThrows(UnsupportedOperationException.class, copiedClient.allowedClaims()::clear);
    assertThrows(UnsupportedOperationException.class, copiedClient.audiences()::clear);
  }

  @Test
  void clientRequestAndResponseRecordsCopyAllListComponents() {
    var create = newLists();
    var createRequest =
        new ClientCreateRequest(
            "client", null, true, false, 900L, 900L, 0L, false, null,
            create.redirects(), create.logout(), create.scopes(), create.grants(), "OPAQUE",
            null, false, null, null, null, null, null, null, create.claims());
    verifyClientLists(
        createRequest.redirectUris(),
        createRequest.postLogoutRedirectUris(),
        createRequest.scopes(),
        createRequest.grantTypes(),
        createRequest.allowedClaims(),
        create);

    var update = newLists();
    var updateRequest =
        new ClientUpdateRequest(
            null, true, false, 900L, 900L, 0L, false, null,
            update.redirects(), update.logout(), update.scopes(), update.grants(), "OPAQUE",
            null, false, null, null, null, null, null, null, update.claims());
    verifyClientLists(
        updateRequest.redirectUris(),
        updateRequest.postLogoutRedirectUris(),
        updateRequest.scopes(),
        updateRequest.grantTypes(),
        updateRequest.allowedClaims(),
        update);

    var response = newLists();
    var clientResponse =
        new ClientResponse(
            "client", "app", false, true, 900L, 900L, 0L, false, null,
            response.redirects(), response.logout(), response.scopes(), response.grants(), "OPAQUE",
            null, false, null, null, null, "public", null, false, "RS256", response.claims());
    verifyClientLists(
        clientResponse.redirectUris(),
        clientResponse.postLogoutRedirectUris(),
        clientResponse.scopes(),
        clientResponse.grantTypes(),
        clientResponse.allowedClaims(),
        response);
  }

  @Test
  void importDtosDefensivelyCopyMapsAndActionListsAndKeepNullCollections() {
    var document = new ConfigDocument(ConfigDocument.FORMATO, Instant.EPOCH, null);
    assertNull(document.apps());
    var nullableRoles = new ArrayList<String>();
    nullableRoles.add(null);
    var endpoint = new EndpointConfig("GET", "/api", null, true, nullableRoles);
    nullableRoles.clear();
    assertEquals(1, endpoint.roles().size());
    assertNull(endpoint.roles().get(0));

    var secrets = new HashMap<String, String>();
    secrets.put("new-client", "secret-value");
    var request = new ConfigImportRequest(document, secrets);
    secrets.put("another-client", "other-secret");
    assertEquals(Map.of("new-client", "secret-value"), request.secretos());
    assertThrows(UnsupportedOperationException.class, () -> request.secretos().clear());

    var actions = new ArrayList<>(List.of(new ConfigImportResult.Action("APP", "app", "CREAR")));
    var result = new ConfigImportResult(false, true, actions, null);
    actions.clear();
    assertEquals(1, result.acciones().size());
    assertThrows(UnsupportedOperationException.class, () -> result.acciones().clear());
    assertNull(new ConfigImportResult(false, true, null, null).acciones());
  }

  private static ClientConfig clientConfig(MutableLists collections) {
    return new ClientConfig(
        "client", false, true, 900L, 900L, 0L, false, null,
        collections.redirects(), collections.logout(), collections.scopes(), collections.grants(),
        "OPAQUE", null, false, "none", null, null, "public", null, "RS256", collections.claims(),
        collections.audiences());
  }

  private static MutableLists newLists() {
    return new MutableLists(
        new ArrayList<>(List.of("https://client.test/callback")),
        new ArrayList<>(List.of("https://client.test/logout")),
        new ArrayList<>(List.of("openid")),
        new ArrayList<>(List.of("authorization_code")),
        new ArrayList<>(List.of("sub")),
        new ArrayList<>(List.of("api")));
  }

  private static void verifyClientLists(
      List<String> redirects,
      List<String> logout,
      List<String> scopes,
      List<String> grants,
      List<String> claims,
      MutableLists source) {
    source.redirects().clear();
    source.logout().clear();
    source.scopes().clear();
    source.grants().clear();
    source.claims().clear();

    assertEquals(List.of("https://client.test/callback"), redirects);
    assertEquals(List.of("https://client.test/logout"), logout);
    assertEquals(List.of("openid"), scopes);
    assertEquals(List.of("authorization_code"), grants);
    assertEquals(List.of("sub"), claims);
    assertThrows(UnsupportedOperationException.class, redirects::clear);
    assertThrows(UnsupportedOperationException.class, logout::clear);
    assertThrows(UnsupportedOperationException.class, scopes::clear);
    assertThrows(UnsupportedOperationException.class, grants::clear);
    assertThrows(UnsupportedOperationException.class, claims::clear);
  }

  private record MutableLists(
      List<String> redirects,
      List<String> logout,
      List<String> scopes,
      List<String> grants,
      List<String> claims,
      List<String> audiences) {}
}
