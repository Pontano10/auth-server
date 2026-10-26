package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

@ExtendWith(MockitoExtension.class)
class EndpointPolicyClientTest {

  @Mock private RestTemplate restTemplate;

  private AuthProperties props;
  private EndpointPolicyClient client;
  private String policyUrl;

  @BeforeEach
  void setUp() {
    props = new AuthProperties();
    props.setIssuer("https://auth.local/auth-server");
    props.setAudience("test-api");
    props.setPolicyCacheTtl(Duration.ofMinutes(5));
    client = new EndpointPolicyClient(restTemplate, props);
    policyUrl = props.buildPolicyUrl();
  }

  @Test
  void emptyResponseRevokesPreviouslyCachedRules() {
    SecurityRuleDto rule = new SecurityRuleDto("/api/**", "GET", Compat.list("ROLE_A"));
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {rule}))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {}))
        .thenThrow(new RestClientException("offline"));
    assertEquals(Compat.list(rule), client.fetchRules());
    assertTrue(client.fetchRules().get(0).authorities().isEmpty());
    assertTrue(client.fetchRules().get(0).authorities().isEmpty());
  }

  @Test
  void invalidMethodsCannotTurnIntoWildcardGrants() {
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenReturn(
            ResponseEntity.ok(
                new SecurityRuleDto[] {new SecurityRuleDto("/**", "TYPO", Compat.list("ROLE_A"))}));
    assertTrue(client.fetchRules().get(0).authorities().isEmpty());
  }

  @Test
  void requestCacheRefreshesAndObservesRevocation() {
    props.setPolicyCacheTtl(Duration.ZERO);
    SecurityRuleDto rule = new SecurityRuleDto("/api/**", "GET", Compat.list("ROLE_A"));
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {rule}))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {}));
    assertEquals(Compat.list(rule), client.currentRules());
    assertTrue(client.currentRules().get(0).authorities().isEmpty());
  }

  @Test
  void fetchRulesReturnsRemoteRulesWhenRequestSucceeds() {
    SecurityRuleDto rule = new SecurityRuleDto("/api/**", "GET", Compat.list("ROLE_A"));
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {rule}));

    List<SecurityRuleDto> result = client.fetchRules();

    assertEquals(Compat.list(rule), result);
  }

  @Test
  void fetchRulesReturnsDenyAllRuleWhenFailClosedAndNoCache() {
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenThrow(new RestClientException("boom"));

    List<SecurityRuleDto> result = client.fetchRules();

    assertEquals(1, result.size());
    assertEquals("/**", result.get(0).pathPattern());
    assertTrue(result.get(0).authorities().isEmpty());
  }

  @Test
  void fetchRulesUsesCachedRulesWhenRemoteFails() {
    SecurityRuleDto cachedRule =
        new SecurityRuleDto("/secure/**", "GET", Compat.list("ROLE_CACHE"));
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenReturn(ResponseEntity.ok(new SecurityRuleDto[] {cachedRule}))
        .thenThrow(new RestClientException("network error"));

    List<SecurityRuleDto> firstCall = client.fetchRules();
    List<SecurityRuleDto> secondCall = client.fetchRules();

    assertEquals(Compat.list(cachedRule), firstCall);
    assertEquals(firstCall, secondCall);
  }

  @Test
  void fetchRulesReturnsEmptyWhenFailClosedDisabledAndNoCache() {
    props.setFailClosed(false);
    props.setUseLastKnownGoodOnError(false);
    when(restTemplate.getForEntity(eq(policyUrl), eq(SecurityRuleDto[].class)))
        .thenThrow(new RestClientException("boom"));

    List<SecurityRuleDto> result = client.fetchRules();

    assertTrue(result.isEmpty());
  }
}
