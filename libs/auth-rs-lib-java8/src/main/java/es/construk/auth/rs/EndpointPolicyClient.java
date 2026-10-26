package es.construk.auth.rs;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.pattern.PathPatternParser;

@Slf4j
public class EndpointPolicyClient implements EndpointPolicySource {

  private static final List<SecurityRuleDto> DENY_ALL_RULES =
      Compat.list(new SecurityRuleDto("/**", null, Compat.list()));

  private final RestTemplate restTemplate;
  private final AuthProperties props;

  @lombok.Value
  @lombok.experimental.Accessors(fluent = true)
  private static class Snapshot {
    List<SecurityRuleDto> rules;
    Instant at;
  }

  private volatile Snapshot snapshot = new Snapshot(Compat.list(), Instant.EPOCH);

  public EndpointPolicyClient(RestTemplate restTemplate, AuthProperties props) {
    this.restTemplate = restTemplate;
    this.props = props;
  }

  public synchronized List<SecurityRuleDto> fetchRules() {
    String url = props.buildPolicyUrl();
    try {
      lombok.val response = restTemplate.getForEntity(url, SecurityRuleDto[].class);
      SecurityRuleDto[] body = response.getBody();
      if (body != null && body.length == 0) {
        snapshot = new Snapshot(Compat.list(), Instant.now());
        return DENY_ALL_RULES;
      }
      if (body == null) {
        return fallbackRules(url, "response body is empty", null);
      }
      for (SecurityRuleDto rule : body) {
        if (rule == null
            || rule.pathPattern() == null
            || !rule.pathPattern().startsWith("/")
            || (rule.httpMethod() != null
                && !rule.httpMethod().trim().isEmpty()
                && DynamicAuthConfigurer.resolveHttpMethod(rule.httpMethod()) == null)
            || rule.authorities() == null
            || rule.authorities().stream().anyMatch(a -> a == null || a.trim().isEmpty())) {
          return fallbackRules(url, "invalid policy response", null);
        }
        try {
          PathPatternParser.defaultInstance.parse(rule.pathPattern());
        } catch (IllegalArgumentException ex) {
          return fallbackRules(url, "invalid policy path", ex);
        }
      }
      List<SecurityRuleDto> rules =
          Arrays.stream(body)
              .filter(Objects::nonNull)
              .collect(java.util.stream.Collectors.toList());
      if (rules.isEmpty()) {
        return fallbackRules(url, "response body only contains null rules", null);
      }

      snapshot = new Snapshot(Compat.listCopy(rules), Instant.now());
      return rules;
    } catch (RestClientException ex) {
      return fallbackRules(url, "error fetching endpoint policies", ex);
    }
  }

  /** Successful responses, including revocations, are refreshed at most once per configured TTL. */
  @Override
  public synchronized List<SecurityRuleDto> currentRules() {
    lombok.val cached = snapshot;
    lombok.val ttl = props.effectivePolicyCacheTtl();
    if (!ttl.isZero() && cached.at().plus(ttl).isAfter(Instant.now())) {
      return cached.rules().isEmpty() ? DENY_ALL_RULES : cached.rules();
    }
    lombok.val refreshed = fetchRules();
    // Cache a denial after a failed refresh too; do not retry the upstream service for every
    // request.
    // An expired grant cannot be extended: fallbackRules already rejects expired snapshots.
    if (snapshot == cached) snapshot = new Snapshot(Compat.listCopy(refreshed), Instant.now());
    return refreshed;
  }

  /** When the current policy snapshot was taken ({@link Instant#EPOCH} before the first fetch). */
  public Instant snapshotTakenAt() {
    return snapshot.at();
  }

  private List<SecurityRuleDto> fallbackRules(String url, String reason, Exception ex) {
    List<SecurityRuleDto> cached = getCachedRulesIfFresh();
    if (!cached.isEmpty() && props.isUseLastKnownGoodOnError()) {
      if (ex == null) {
        log.warn("Using cached endpoint policies due to {}. URL={}", reason, url);
      } else {
        log.warn("Using cached endpoint policies due to {}. URL={}", reason, url, ex);
      }
      return cached;
    }

    if (props.isFailClosed()) {
      if (ex == null) {
        log.error("Fail-closed enabled: denying all requests because {}. URL={}", reason, url);
      } else {
        log.error("Fail-closed enabled: denying all requests because {}. URL={}", reason, url, ex);
      }
      return DENY_ALL_RULES;
    }

    if (ex == null) {
      log.warn("Returning empty policy set because {}. URL={}", reason, url);
    } else {
      log.warn("Returning empty policy set because {}. URL={}", reason, url, ex);
    }
    return Compat.list();
  }

  private List<SecurityRuleDto> getCachedRulesIfFresh() {
    lombok.val cached = snapshot;
    lombok.val cachedRules = cached.rules();
    if (cachedRules.isEmpty()) {
      return Compat.list();
    }
    lombok.val ttl = props.effectivePolicyCacheTtl();
    if (ttl.isZero() || !cached.at().plus(ttl).isAfter(Instant.now())) {
      return Compat.list();
    }
    return cachedRules;
  }
}
