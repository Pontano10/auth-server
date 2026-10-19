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
      List.of(new SecurityRuleDto("/**", null, List.of()));

  private final RestTemplate restTemplate;
  private final AuthProperties props;

  private record Snapshot(List<SecurityRuleDto> rules, Instant at) {}

  private volatile Snapshot snapshot = new Snapshot(List.of(), Instant.EPOCH);

  public EndpointPolicyClient(RestTemplate restTemplate, AuthProperties props) {
    this.restTemplate = restTemplate;
    this.props = props;
  }

  public synchronized List<SecurityRuleDto> fetchRules() {
    String url = props.buildPolicyUrl();
    try {
      var response = restTemplate.getForEntity(url, SecurityRuleDto[].class);
      SecurityRuleDto[] body = response.getBody();
      if (body != null && body.length == 0) {
        snapshot = new Snapshot(List.of(), Instant.now());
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
                && !rule.httpMethod().isBlank()
                && DynamicAuthConfigurer.resolveHttpMethod(rule.httpMethod()) == null)
            || rule.authorities() == null
            || rule.authorities().stream().anyMatch(a -> a == null || a.isBlank())) {
          return fallbackRules(url, "invalid policy response", null);
        }
        try {
          PathPatternParser.defaultInstance.parse(rule.pathPattern());
        } catch (IllegalArgumentException ex) {
          return fallbackRules(url, "invalid policy path", ex);
        }
      }
      List<SecurityRuleDto> rules = Arrays.stream(body).filter(Objects::nonNull).toList();
      if (rules.isEmpty()) {
        return fallbackRules(url, "response body only contains null rules", null);
      }

      snapshot = new Snapshot(List.copyOf(rules), Instant.now());
      return rules;
    } catch (RestClientException ex) {
      return fallbackRules(url, "error fetching endpoint policies", ex);
    }
  }

  /** Successful responses, including revocations, are refreshed at most once per configured TTL. */
  @Override
  public synchronized List<SecurityRuleDto> currentRules() {
    var cached = snapshot;
    var ttl = props.getPolicyCacheTtl();
    if (ttl != null
        && !ttl.isNegative()
        && !ttl.isZero()
        && cached.at().plus(ttl).isAfter(Instant.now())) {
      return cached.rules().isEmpty() ? DENY_ALL_RULES : cached.rules();
    }
    var refreshed = fetchRules();
    // Cache a denial after a failed refresh too; do not retry the upstream service for every
    // request.
    // An expired grant cannot be extended: fallbackRules already rejects expired snapshots.
    if (snapshot == cached) snapshot = new Snapshot(List.copyOf(refreshed), Instant.now());
    return refreshed;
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
    return List.of();
  }

  private List<SecurityRuleDto> getCachedRulesIfFresh() {
    var cached = snapshot;
    var cachedRules = cached.rules();
    if (cachedRules.isEmpty()) {
      return List.of();
    }
    if (props.getPolicyCacheTtl() == null
        || props.getPolicyCacheTtl().isZero()
        || props.getPolicyCacheTtl().isNegative()) {
      return List.of();
    }
    if (!cached.at().plus(props.getPolicyCacheTtl()).isAfter(Instant.now())) {
      return List.of();
    }
    return cachedRules;
  }
}
