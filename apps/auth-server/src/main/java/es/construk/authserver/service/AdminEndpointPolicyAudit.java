package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.EndpointPolicy;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.EndpointPolicyRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Ayuda a detectar endpoints /admin/**:
 * 1) Potencialmente inseguros: sin @PreAuthorize y sin match en reglas estáticas/dinámicas.
 * 2) Sin EndpointPolicy (informativo): no están cubiertos por oidc_endpoint_policy para la app GLOBAL.
 * No cambia la seguridad, solo registra avisos para poder auditar.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AdminEndpointPolicyAudit {

    private static final String APP_GLOBAL = "GLOBAL";
    private static final String ADMIN_PREFIX = "/admin";

    private final EndpointPolicyRepository endpointPolicyRepository;
    private final AudienceRepository audienceRepository;
    private final RequestMappingHandlerMapping requestMappingHandlerMapping;

    private final AntPathMatcher ant = new AntPathMatcher();

    @EventListener(ApplicationReadyEvent.class)
    public void auditAdminEndpoints() {
        List<EndpointPolicy> policies = loadGlobalPolicies();

        record PolicyKey(String method, String pattern) {}
        List<PolicyKey> policyKeys = policies.stream()
                .map(p -> new PolicyKey(p.getHttpMethod().name(), p.getPathPattern()))
                .toList();

        // Reglas estáticas de SecurityConfig (adminApi chain)
        record StaticRule(String pattern, String note) {}
        List<StaticRule> staticRules = List.of(
                new StaticRule("/admin/superadmin/**", "SecurityConfig: solo superadmin"),
                new StaticRule("/admin/apps/**", "SecurityConfig: admin o superadmin"),
                new StaticRule("/admin/clients/**", "SecurityConfig: admin o superadmin"),
                new StaticRule("/admin/groups/**", "SecurityConfig: admin o superadmin"),
                new StaticRule("/admin/invitations/**", "SecurityConfig: admin o superadmin"),
                new StaticRule("/admin/user/**", "SecurityConfig: user, admin o superadmin")
        );

        List<String> insecure = new ArrayList<>();
        List<String> missingPolicy = new ArrayList<>();

        for (var entry : requestMappingHandlerMapping.getHandlerMethods().entrySet()) {
            RequestMappingInfo info = entry.getKey();
            var handlerMethod = entry.getValue();

            Set<String> patterns = info.getPatternValues();
            if (patterns == null || patterns.isEmpty()) continue;

            boolean hasPreAuthorize =
                    AnnotatedElementUtils.hasAnnotation(handlerMethod.getBeanType(), PreAuthorize.class) ||
                    AnnotatedElementUtils.hasAnnotation(handlerMethod.getMethod(), PreAuthorize.class);

            for (String path : patterns) {
                if (path == null || !path.startsWith(ADMIN_PREFIX)) continue;

                Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
                EnumSet<RequestMethod> effective = methods == null || methods.isEmpty()
                        ? EnumSet.allOf(RequestMethod.class)
                        : EnumSet.copyOf(methods);

                for (RequestMethod rm : effective) {
                    // Solo auditamos verbos típicos de API.
                    if (rm == RequestMethod.TRACE) continue;

                    boolean matchedByPolicy = false;
                    for (PolicyKey pk : policyKeys) {
                        if (!pk.method().equalsIgnoreCase(rm.name())) continue;
                        if (ant.match(pk.pattern(), path)) {
                            matchedByPolicy = true;
                            break;
                        }
                    }

                    boolean matchedByStaticRule = false;
                    for (StaticRule sr : staticRules) {
                        if (ant.match(sr.pattern(), path)) {
                            matchedByStaticRule = true;
                            break;
                        }
                    }

                    if (!matchedByPolicy) {
                        missingPolicy.add(rm.name() + " " + path);
                    }

                    // Inseguro: sin @PreAuthorize, sin reglas estáticas, sin policies.
                    if (!hasPreAuthorize && !matchedByStaticRule && !matchedByPolicy) {
                        insecure.add(rm.name() + " " + path);
                    }
                }
            }
        }

        if (!insecure.isEmpty()) {
            insecure.sort(String::compareToIgnoreCase);
            log.warn("Hay {} endpoints /admin/** potencialmente inseguros (sin @PreAuthorize y sin match en SecurityConfig/policies):", insecure.size());
            for (String line : insecure) log.warn("  - {}", line);
        } else {
            log.info("Audit /admin/**: OK (no se detectan endpoints potencialmente inseguros).");
        }

        if (!missingPolicy.isEmpty()) {
            missingPolicy.sort(String::compareToIgnoreCase);
            log.info("Hay {} endpoints /admin/** sin EndpointPolicy para la app '{}'(informativo):", missingPolicy.size(), APP_GLOBAL);
            for (String line : missingPolicy) log.info("  - {}", line);
            log.info("Esto NO implica que estén públicos: pueden estar protegidos por @PreAuthorize o por reglas estáticas de SecurityConfig.");
        } else {
            log.info("Audit policies /admin/**: OK (todas las rutas están cubiertas por EndpointPolicy para la app '{}').", APP_GLOBAL);
        }
    }

    private List<EndpointPolicy> loadGlobalPolicies() {
        List<Audience> audiences = audienceRepository.findByApp_Code(APP_GLOBAL);
        if (audiences == null || audiences.isEmpty()) {
            // Fallback: comportamiento anterior (por si el appCode no coincide)
            return endpointPolicyRepository.findEnabledByAudience(APP_GLOBAL);
        }

        List<EndpointPolicy> all = new ArrayList<>();
        for (Audience a : audiences) {
            if (a.getId() == null) continue;
            for (EndpointPolicy ep : endpointPolicyRepository.findByAudienceIdWithRoles(a.getId())) {
                if (ep.isEnabled()) all.add(ep);
            }
        }
        return all;
    }
}
