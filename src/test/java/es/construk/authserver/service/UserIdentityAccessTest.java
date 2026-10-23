package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.entity.User;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;

class UserIdentityAccessTest {
  private final PairwiseSubjectService pairwiseSubjects = mock(PairwiseSubjectService.class);
  private final UserIdentityAccess access = new UserIdentityAccess(pairwiseSubjects);

  @Test
  void localSessionAndPairwiseBearerResolveToTheSameInternalOwner() {
    User user = new User();
    user.setUserId("local-user");
    user.setUsername("alice");
    user.setPasswordHash("hash");
    user.setEnabled(true);
    var local =
        new UsernamePasswordAuthenticationToken(
            new SecurityUser(user, List.of()), null, List.of());
    assertTrue(access.isOwner(local, "local-user"));
    assertFalse(access.isOwner(local, "another-user"));

    when(pairwiseSubjects.internalUserId("client-a", "pairwise-subject"))
        .thenReturn("local-user");
    var principal =
        new DefaultOAuth2AuthenticatedPrincipal(
            Map.of("sub", "pairwise-subject", "client_id", "client-a"),
            List.of(new SimpleGrantedAuthority("SCOPE_openid")));
    var bearer = new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    assertTrue(access.isOwner(bearer, "local-user"));
    assertFalse(access.isOwner(bearer, "another-user"));
    verify(pairwiseSubjects, times(2)).internalUserId("client-a", "pairwise-subject");
  }

  @Test
  void incompleteOrUnmappedBearerIdentityFailsClosed() {
    var missingClient =
        new DefaultOAuth2AuthenticatedPrincipal(Map.of("sub", "subject"), List.of());
    var missingSub =
        new DefaultOAuth2AuthenticatedPrincipal(Map.of("client_id", "client-a"), List.of());
    var noMapping =
        new DefaultOAuth2AuthenticatedPrincipal(
            Map.of("sub", "unknown", "client_id", "client-a"), List.of());
    assertFalse(
        access.isOwner(
            new UsernamePasswordAuthenticationToken(missingClient, null, List.of()), "local"));
    assertFalse(
        access.isOwner(
            new UsernamePasswordAuthenticationToken(missingSub, null, List.of()), "local"));
    assertFalse(
        access.isOwner(
            new UsernamePasswordAuthenticationToken(noMapping, null, List.of()), "local"));
    assertFalse(access.isOwner(null, "local"));
    assertFalse(access.isOwner(null, null));
  }
}
