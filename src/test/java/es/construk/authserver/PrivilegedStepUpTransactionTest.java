package es.construk.authserver;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.service.PrivilegedStepUp;
import es.construk.authserver.service.RecentIdentityAuthentication;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;

class PrivilegedStepUpTransactionTest extends SecurityFlowTestSupport {
  @Autowired PrivilegedStepUp stepUp;
  @MockitoBean RecentIdentityAuthentication recent;

  @AfterEach
  void clearSecurityContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void evidenceAndPrivilegedOperationShareOneTransaction() {
    var actor = actor();
    authenticate(actor.getUserId(), clientId());
    doAnswer(
            invocation -> {
              assertTrue(TransactionSynchronizationManager.isActualTransactionActive());
              return null;
            })
        .when(recent)
        .require(actor.getUserId(), false);

    String result =
        stepUp.execute(
            "CLIENT_UPDATE",
            () -> {
              assertTrue(TransactionSynchronizationManager.isActualTransactionActive());
              return "updated";
            });

    assertEquals("updated", result);
    assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
    verify(recent).require(actor.getUserId(), false);
  }

  @Test
  void rejectedStepUpDoesNotExecuteTheProtectedOperation() {
    var actor = actor();
    authenticate(actor.getUserId(), clientId());
    doThrow(new es.construk.authserver.exception.IdentityReauthenticationRequiredException())
        .when(recent)
        .require(actor.getUserId(), false);

    assertThrows(
        es.construk.authserver.exception.IdentityReauthenticationRequiredException.class,
        () -> stepUp.execute("CLIENT_UPDATE", () -> fail("must not execute")));
    assertFalse(TransactionSynchronizationManager.isActualTransactionActive());
  }

  @Test
  void missingOrMalformedBearerSubjectCannotRunPrivilegedOperation() {
    SecurityContextHolder.clearContext();
    assertThrows(
        es.construk.authserver.exception.IdentityReauthenticationRequiredException.class,
        () -> stepUp.execute("CLIENT_UPDATE", () -> fail("must not execute")));

    var authorities = List.<GrantedAuthority>of(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin"));
    var attributes = new java.util.HashMap<String, Object>();
    attributes.put("sub", null);
    var principal = new DefaultOAuth2AuthenticatedPrincipal("actor", attributes, authorities);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new BearerTokenAuthentication(
                principal,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "test-token", null, null),
                authorities));
    assertThrows(
        es.construk.authserver.exception.IdentityReauthenticationRequiredException.class,
        () -> stepUp.execute("CLIENT_UPDATE", () -> fail("must not execute")));
  }

  private User actor() {
    var actor = new User();
    actor.setUsername("step-up-" + java.util.UUID.randomUUID());
    actor.setEmail("step-up-" + java.util.UUID.randomUUID() + "@test.local");
    actor.setPasswordHash(passwords.encode("TestPassword123!"));
    actor.setPasswordChangedAt(Instant.now());
    return users.save(actor);
  }

  private String clientId() {
    String clientId = "step-up-client-" + java.util.UUID.randomUUID();
    clients.save(new Client(clientId));
    return clientId;
  }

  private static void authenticate(String subject, String clientId) {
    List<GrantedAuthority> authorities =
        List.of(new SimpleGrantedAuthority("ROLE_GLOBAL_superadmin"));
    var principal =
        new DefaultOAuth2AuthenticatedPrincipal(
            subject, Map.of("sub", subject, "client_id", clientId), authorities);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new BearerTokenAuthentication(
                principal,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "test-token", null, null),
                authorities));
  }
}
