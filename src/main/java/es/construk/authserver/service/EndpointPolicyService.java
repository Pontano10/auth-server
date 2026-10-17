package es.construk.authserver.service;

import es.construk.authserver.data.response.SecurityRuleDto;
import es.construk.authserver.jpa.entity.EndpointPolicy;
import es.construk.authserver.jpa.entity.RolePermission;
import es.construk.authserver.jpa.repository.EndpointPolicyRepository;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class EndpointPolicyService {

  private final EndpointPolicyRepository endpointPolicyRepository;

  @Transactional(readOnly = true)
  public List<SecurityRuleDto> rulesForAppCode(String appCode) {
    List<EndpointPolicy> policies = endpointPolicyRepository.findEnabledByAppCode(appCode);
    return toRules(policies);
  }

  @Transactional(readOnly = true)
  public List<SecurityRuleDto> rulesForAudience(String audValue) {
    List<EndpointPolicy> policies = endpointPolicyRepository.findEnabledByAudience(audValue);
    return toRules(policies);
  }

  private List<SecurityRuleDto> toRules(List<EndpointPolicy> policies) {
    if (policies.isEmpty()) {
      return List.of();
    }

    List<SecurityRuleDto> result = new ArrayList<>();

    for (EndpointPolicy ep : policies) {
      String appCode = ep.getAudience().getApp().getCode(); // _app.code

      // Extraer authorities tipo ROLE_APP_CODE_ROLE
      Set<String> authorities = new LinkedHashSet<>();
      for (RolePermission rp : ep.getRolePermissions()) {
        String roleName = rp.getRole().getName(); // p.ej. "ADMIN"
        String authority = "ROLE_" + appCode + "_" + roleName;
        authorities.add(authority);
      }

      result.add(
          new SecurityRuleDto(
              ep.getPathPattern(), // "/api/admin/**"
              ep.getHttpMethod().name(), // "GET", "POST", ...
              List.copyOf(authorities)));
    }

    result.sort(
        Comparator.comparing(
                (SecurityRuleDto rule) ->
                    org.springframework.web.util.pattern.PathPatternParser.defaultInstance.parse(
                        rule.pathPattern()),
                org.springframework.web.util.pattern.PathPattern.SPECIFICITY_COMPARATOR)
            .thenComparing(SecurityRuleDto::pathPattern)
            .thenComparing(SecurityRuleDto::httpMethod));
    return List.copyOf(result);
  }

  @Transactional(readOnly = true)
  public boolean allows(
      String audience,
      jakarta.servlet.http.HttpServletRequest request,
      org.springframework.security.core.Authentication authentication) {
    for (var rule : rulesForAudience(audience)) {
      var matcher =
          org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
              .pathPattern(
                  org.springframework.http.HttpMethod.valueOf(rule.httpMethod()),
                  rule.pathPattern());
      if (matcher.matches(request))
        return authentication != null
            && authentication.isAuthenticated()
            && rule.authorities().stream()
                .anyMatch(
                    required ->
                        authentication.getAuthorities().stream()
                            .anyMatch(actual -> required.equals(actual.getAuthority())));
    }
    return false;
  }
}
