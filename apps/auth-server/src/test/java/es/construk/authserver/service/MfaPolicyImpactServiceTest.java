package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import es.construk.authserver.bff.BffPortalAdminProperties;
import es.construk.authserver.jpa.entity.App;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.Role;
import es.construk.authserver.jpa.entity.User;
import es.construk.authserver.jpa.entity.UserRole;
import es.construk.authserver.jpa.repository.AppAdminUserRepository;
import es.construk.authserver.jpa.repository.UserAppStateRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import es.construk.authserver.security.MfaFactor;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;

/** P2.25-B: the superadministrators' way into the portal is never given up. */
class MfaPolicyImpactServiceTest {
  private final MfaScopePolicyService scopes = mock(MfaScopePolicyService.class);
  private final MfaPolicyService policies = mock(MfaPolicyService.class);
  private final UserRepository users = mock(UserRepository.class);
  private final UserRoleRepository userRoles = mock(UserRoleRepository.class);
  private final AppAdminUserRepository appAdmins = mock(AppAdminUserRepository.class);
  private final UserAppStateRepository states = mock(UserAppStateRepository.class);
  private final PairwiseSubjectService pairwise = mock(PairwiseSubjectService.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  @SuppressWarnings("unchecked")
  private final ObjectProvider<BffPortalAdminProperties> portal = mock(ObjectProvider.class);

  private final MfaPolicyImpactService service =
      new MfaPolicyImpactService(
          scopes, policies, users, userRoles, appAdmins, states, pairwise, portal, audit);

  private final Client portalClient = new Client("portal");
  private final User superadmin = new User();

  @BeforeEach
  void setup() {
    var props = new BffPortalAdminProperties();
    props.setClientId("portal");
    when(portal.getIfAvailable()).thenReturn(props);
    App global = new App();
    global.setCode("GLOBAL");
    portalClient.setApp(global);
    when(scopes.interactiveClients(anyString(), any())).thenReturn(List.of(portalClient));
    superadmin.setUserId("root");
    superadmin.setUsername("root");
    when(users.findAll()).thenReturn(List.of(superadmin));
    Role role = new Role();
    role.setApp(global);
    role.setName("superadmin");
    UserRole held = new UserRole();
    held.setRole(role);
    when(userRoles.findByIdUserId("root")).thenReturn(List.of(held));
    when(policies.enrolled(superadmin)).thenReturn(List.of(MfaFactor.EMAIL_CODE));
    when(scopes.forUserRoles("root")).thenReturn(MfaScopePolicyService.RoleDemand.NONE);
    // Before the change the mailed code counts; after it, only an authenticator app.
    when(scopes.forClient("portal")).thenReturn(resolved(false, "EMAIL_CODE"), resolved(true, "TOTP"));
  }

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void leavingNoSuperadminInThePortalIsRefusedWhateverIsAccepted() {
    var ex =
        assertThrows(
            MfaPolicyImpactService.ImpactConflict.class,
            () -> service.updateRole("superadmin", new MfaScopePolicyService.Setting(true, null, 2, null), 99));
    assertEquals("mfa_policy_locks_out_superadmins", ex.code());
    assertTrue(ex.impact().leavesNoSuperadmin());
    assertTrue(ex.impact().refused());
    assertFalse(ex.impact().includesYou());
    var account = ex.impact().accounts().get(0);
    assertTrue(account.superadmin());
    assertEquals(List.of("portal"), account.clients());
    assertEquals(List.of("TOTP"), account.methods());
    verify(audit, never()).record(anyString(), anyString(), anyString(), any(), anyString());
  }

  @Test
  void lockingYourselfOutOfThePortalIsRefusedFirst() {
    var principal =
        new DefaultOAuth2AuthenticatedPrincipal(
            Map.of("sub", "pub-root", "client_id", "portal"), List.of());
    var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "t", Instant.now(), null);
    SecurityContextHolder.getContext()
        .setAuthentication(new BearerTokenAuthentication(principal, token, List.of()));
    when(pairwise.internalUserId("portal", "pub-root")).thenReturn("root");
    var ex =
        assertThrows(
            MfaPolicyImpactService.ImpactConflict.class,
            () -> service.updateScope("global", null, new MfaScopePolicyService.Setting(true, null, null, null), 99));
    assertEquals("mfa_policy_locks_you_out", ex.code());
    assertTrue(ex.impact().locksYouOut());
    assertTrue(ex.impact().accounts().get(0).you());
  }

  @Test
  void anotherAccountLeftOutIsSavedOnceAccepted() {
    var admin = new User();
    admin.setUserId("ops");
    admin.setUsername("ops");
    when(users.findAll()).thenReturn(List.of(superadmin, admin));
    Role role = new Role();
    role.setApp(portalClient.getApp());
    role.setName("admin");
    UserRole held = new UserRole();
    held.setRole(role);
    when(userRoles.findByIdUserId("ops")).thenReturn(List.of(held));
    when(policies.enrolled(admin)).thenReturn(List.of(MfaFactor.EMAIL_CODE));
    when(policies.enrolled(superadmin)).thenReturn(List.of(MfaFactor.EMAIL_CODE, MfaFactor.TOTP));
    when(scopes.forUserRoles("ops")).thenReturn(MfaScopePolicyService.RoleDemand.NONE);
    var view = mock(MfaScopePolicyService.ScopeView.class);
    when(scopes.update(any(), any(), any())).thenReturn(view);
    var in = new MfaScopePolicyService.Setting(true, null, null, null);

    var ex =
        assertThrows(
            MfaPolicyImpactService.ImpactConflict.class,
            () -> service.updateScope("global", null, in, null));
    assertEquals("mfa_policy_affects_accounts", ex.code());
    assertEquals(1, ex.impact().affected());
    assertEquals("ops", ex.impact().accounts().get(0).username());
    assertFalse(ex.impact().accounts().get(0).superadmin());

    String reviewed = ex.impact().fingerprint();
    assertNotNull(reviewed);
    // The same number of accounts but not the reviewed set: asked again (P2.28).
    when(scopes.forClient("portal")).thenReturn(resolved(false, "EMAIL_CODE"), resolved(true, "TOTP"));
    var changed =
        assertThrows(
            MfaPolicyImpactService.ImpactConflict.class,
            () -> service.updateScope("global", null, in, 1, "0123456789abcdef0123456789abcdef"));
    assertEquals("mfa_policy_affected_changed", changed.code());
    assertEquals(reviewed, changed.impact().fingerprint());

    when(scopes.forClient("portal")).thenReturn(resolved(false, "EMAIL_CODE"), resolved(true, "TOTP"));
    assertEquals(view, service.updateScope("global", null, in, 1, reviewed));
    verify(audit).record("MFA_POLICY_ACCOUNTS_AFFECTED", "MFA_POLICY", "global", null, "accounts=1 accepted=1");
  }

  @Test
  void theFingerprintDependsOnTheExactSetNotOnTheOrder() {
    var one = new LinkedHashMap<String, List<String>>();
    one.put("a", List.of("c2", "c1"));
    one.put("b", List.of("c1"));
    var same = new LinkedHashMap<String, List<String>>();
    same.put("b", List.of("c1"));
    same.put("a", List.of("c1", "c2"));
    var other = new LinkedHashMap<String, List<String>>();
    other.put("a", List.of("c1", "c2"));
    other.put("x", List.of("c1"));
    assertEquals(MfaPolicyImpactService.fingerprint(one), MfaPolicyImpactService.fingerprint(same));
    assertNotEquals(MfaPolicyImpactService.fingerprint(one), MfaPolicyImpactService.fingerprint(other));
    assertEquals(32, MfaPolicyImpactService.fingerprint(one).length());
    assertNull(MfaPolicyImpactService.fingerprint(Map.of()));
  }

  private static MfaScopePolicyService.Resolved resolved(boolean require, String only) {
    Map<String, Boolean> methods = new LinkedHashMap<>();
    Map<String, String> sources = new LinkedHashMap<>();
    for (MfaFactor f : MfaFactor.values()) {
      methods.put(f.name(), f.name().equals(only));
      sources.put(f.name(), "GLOBAL");
    }
    return new MfaScopePolicyService.Resolved(
        require, "GLOBAL", 1, "DEFAULT", 1, "DEFAULT", methods, sources, List.of(only));
  }
}
