package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.Consent;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.ConsentRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ConsentClaimsTest {
  @Test
  void receiptRequiresTheSameClaimDestinationAndEssentialnessTheUserGranted() {
    var consents = mock(ConsentRepository.class);
    var users = mock(UserRepository.class);
    var clients = mock(ClientRepository.class);
    var existing = new Consent();
    existing.setId("receipt");
    existing.setScopes("openid email profile");
    existing.setClaims("{\"userinfo\":{\"email\":null}}");
    when(consents.findByUserUserIdAndClientClientId("user", "client"))
        .thenReturn(Optional.of(existing));
    var service = new ConsentService(consents, users, clients, mock(OpSessionManager.class));

    assertEquals(
        "receipt",
        service.currentReceipt(
            "user", "client", "openid email", "{\"userinfo\":{\"email\":null}}"));
    assertNull(
        service.currentReceipt(
            "user", "client", "openid email", "{\"id_token\":{\"email\":null}}"));
    assertNull(
        service.currentReceipt(
            "user",
            "client",
            "openid email",
            "{\"userinfo\":{\"email\":{\"essential\":true}}}"));

    existing.setScopes("openid  email");
    assertNull(service.currentReceipt("user", "client", "openid email"));
  }

  @Test
  void aGroupRestrictedConsentCannotBeReusedForAllGroupsAndCanBeBroadenedAfterAcceptance() {
    var consents = mock(ConsentRepository.class);
    var users = mock(UserRepository.class);
    var clients = mock(ClientRepository.class);
    var user = new User();
    user.setUserId("user");
    user.setEnabled(true);
    var client = new Client("client");
    var existing = new Consent();
    existing.setId("receipt");
    existing.setUser(user);
    existing.setClient(client);
    existing.setScopes("openid profile group:team-a");
    when(consents.findByUserUserIdAndClientClientId("user", "client"))
        .thenReturn(Optional.of(existing));
    when(consents.findForUpdate("user", "client")).thenReturn(Optional.of(existing));
    when(consents.save(existing)).thenReturn(existing);
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    var service = new ConsentService(consents, users, clients, mock(OpSessionManager.class));

    assertNull(service.currentReceipt("user", "client", "openid profile"));
    assertEquals(
        "receipt", service.currentReceipt("user", "client", "openid profile group:team-a"));

    service.saveOrMerge(user, client, "openid profile");
    assertEquals("openid profile", existing.getScopes());
    assertEquals("receipt", service.currentReceipt("user", "client", "openid profile"));
  }

  @Test
  void firstAcceptedGroupRestrictionIsPersistedInsteadOfBecomingAllGroups() {
    var consents = mock(ConsentRepository.class);
    var users = mock(UserRepository.class);
    var user = new User();
    user.setUserId("user");
    user.setEnabled(true);
    var client = new Client("client");
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(consents.findForUpdate("user", "client")).thenReturn(Optional.empty());
    when(consents.save(any(Consent.class)))
        .thenAnswer(
            invocation -> {
              Consent consent = invocation.getArgument(0);
              consent.setId("receipt");
              return consent;
            });
    var service = new ConsentService(consents, users, mock(ClientRepository.class), mock(OpSessionManager.class));

    service.saveOrMerge(user, client, "openid profile attributes group:team-a");
    var captor = org.mockito.ArgumentCaptor.forClass(Consent.class);
    verify(consents).save(captor.capture());
    var saved = captor.getValue();
    when(consents.findByUserUserIdAndClientClientId("user", "client"))
        .thenReturn(Optional.of(saved));

    assertEquals("openid profile attributes group:team-a", saved.getScopes());
    assertEquals(
        "receipt",
        service.currentReceipt(
            "user", "client", "openid profile attributes group:team-a"));
    assertNull(
        service.currentReceipt("user", "client", "openid profile attributes"));
  }

  @Test
  void acceptingClaimsStoresCanonicalRequestAndPreservesEarlierGrants() {
    var consents = mock(ConsentRepository.class);
    var users = mock(UserRepository.class);
    var clients = mock(ClientRepository.class);
    var user = new User();
    user.setUserId("user");
    user.setEnabled(true);
    var client = new Client("client");
    client.setAllowedClaims(Set.of("name"));
    var existing = new Consent();
    existing.setId("receipt");
    existing.setUser(user);
    existing.setClient(client);
    existing.setScopes("openid email");
    existing.setClaims("{\"userinfo\":{\"email\":null}}");
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(consents.findForUpdate("user", "client")).thenReturn(Optional.of(existing));
    when(consents.save(existing)).thenReturn(existing);
    var service = new ConsentService(consents, users, clients, mock(OpSessionManager.class));

    String receipt =
        service.saveOrMerge(
            user,
            client,
            "openid email profile",
            "{\"id_token\":{\"name\":{\"essential\":true}}}");

    assertEquals("receipt", receipt);
    assertEquals(
        "{\"id_token\":{\"name\":{\"essential\":true}},\"userinfo\":{\"email\":null}}",
        existing.getClaims());
    assertTrue(existing.getScopes().contains("email"));
    verify(consents).save(existing);
  }

  @Test
  void acceptanceRejectsClaimsOutsideClientAllowlistButAllowsIndividualClaimsWithoutTheirScope() {
    var consents = mock(ConsentRepository.class);
    var users = mock(UserRepository.class);
    var client = new Client("client");
    client.setAllowedClaims(Set.of("name"));
    var user = new User();
    user.setUserId("user");
    user.setEnabled(true);
    when(users.findByUserIdForUpdate("user")).thenReturn(Optional.of(user));
    when(consents.save(any(Consent.class)))
        .thenAnswer(
            invocation -> {
              Consent consent = invocation.getArgument(0);
              consent.setId("new-receipt");
              return consent;
            });
    var service = new ConsentService(consents, users, mock(ClientRepository.class), mock(OpSessionManager.class));

    var notAllowed =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> service.saveOrMerge(user, client, "openid profile", "{\"userinfo\":{\"email\":null}}"));
    assertEquals("invalid_request", notAllowed.getCode());

    assertEquals(
        "new-receipt",
        service.saveOrMerge(user, client, "openid", "{\"id_token\":{\"name\":null}}"));
    var malformedScope =
        assertThrows(
            es.construk.authserver.exception.OAuthJsonException.class,
            () -> service.saveOrMerge(user, client, "", "{\"id_token\":{\"name\":null}}"));
    assertEquals("invalid_scope", malformedScope.getCode());
  }
}
