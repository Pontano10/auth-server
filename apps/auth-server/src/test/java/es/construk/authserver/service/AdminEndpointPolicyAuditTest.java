package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import es.construk.authserver.jpa.entity.Audience;
import es.construk.authserver.jpa.entity.EndpointPolicy;
import es.construk.authserver.jpa.entity.HttpMethodPolicy;
import es.construk.authserver.jpa.repository.AudienceRepository;
import es.construk.authserver.jpa.repository.EndpointPolicyRepository;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

class AdminEndpointPolicyAuditTest {
  private final EndpointPolicyRepository policies = mock(EndpointPolicyRepository.class);
  private final AudienceRepository audiences = mock(AudienceRepository.class);
  private final RequestMappingHandlerMapping mappings = mock(RequestMappingHandlerMapping.class);
  private final AdminEndpointPolicyAudit audit =
      new AdminEndpointPolicyAudit(policies, audiences, mappings);

  @Test
  void fallbackAuditReportsOnlyUnprotectedUnmatchedAdminEndpoints()
      throws ReflectiveOperationException {
    when(audiences.findByApp_Code("GLOBAL")).thenReturn(List.of());
    when(policies.findEnabledByAudience("GLOBAL")).thenReturn(List.of());

    var handlers = new LinkedHashMap<RequestMappingInfo, HandlerMethod>();
    handlers.put(mapping("/admin/open", RequestMethod.GET), handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/apps/{appCode}", RequestMethod.POST),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/superadmin/keys", RequestMethod.POST),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/user/{userId}", RequestMethod.PUT), handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/clients/{clientId}", RequestMethod.DELETE),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/class-guarded", RequestMethod.GET),
        handler(ClassGuardedEndpoint.class, "endpoint"));
    handlers.put(
        mapping("/admin/method-guarded", RequestMethod.GET),
        handler(OpenEndpoint.class, "guarded"));
    handlers.put(mapping("/admin/trace", RequestMethod.TRACE), handler(OpenEndpoint.class, "open"));
    handlers.put(mapping("/health", RequestMethod.GET), handler(OpenEndpoint.class, "open"));
    handlers.put(mapping("/admin/all-methods"), handler(OpenEndpoint.class, "open"));
    when(mappings.getHandlerMethods()).thenReturn(handlers);

    var logs = captureLogs(audit::auditAdminEndpoints);

    var warnings = messages(logs, Level.WARN);
    var information = messages(logs, Level.INFO);
    assertContains(warnings, "GET /admin/open");
    assertContains(warnings, "GET /admin/all-methods");
    assertNotContains(warnings, "POST /admin/apps/{appCode}");
    assertNotContains(warnings, "POST /admin/superadmin/keys");
    assertNotContains(warnings, "PUT /admin/user/{userId}");
    assertNotContains(warnings, "DELETE /admin/clients/{clientId}");
    assertNotContains(warnings, "/admin/class-guarded");
    assertNotContains(warnings, "/admin/method-guarded");
    assertNotContains(warnings, "TRACE /admin/trace");
    assertNotContains(warnings, "/health");
    assertContains(information, "POST /admin/apps/{appCode}");
    verify(policies).findEnabledByAudience("GLOBAL");
  }

  @Test
  void enabledGlobalAudiencePoliciesMatchMethodAndPathAndSkipDisabledPolicies()
      throws ReflectiveOperationException {
    var noId = new Audience();
    var global = new Audience();
    global.setId(42L);
    when(audiences.findByApp_Code("GLOBAL")).thenReturn(List.of(noId, global));
    when(policies.findByAudienceIdWithRoles(42L))
        .thenReturn(
            List.of(
                policy(HttpMethodPolicy.GET, "/admin/policy-matched/**", true),
                policy(HttpMethodPolicy.POST, "/admin/policy-matched-disabled/**", false)));

    var handlers = new LinkedHashMap<RequestMappingInfo, HandlerMethod>();
    handlers.put(
        mapping("/admin/policy-matched/covered", RequestMethod.GET),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/policy-matched/wrong-method", RequestMethod.POST),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/policy-matched-disabled/route", RequestMethod.POST),
        handler(OpenEndpoint.class, "open"));
    handlers.put(
        mapping("/admin/superadmin/guarded-policy", RequestMethod.GET),
        handler(OpenEndpoint.class, "open"));
    when(mappings.getHandlerMethods()).thenReturn(handlers);

    var logs = captureLogs(audit::auditAdminEndpoints);

    var warnings = messages(logs, Level.WARN);
    var information = messages(logs, Level.INFO);
    assertNotContains(warnings, "GET /admin/policy-matched/covered");
    assertContains(warnings, "POST /admin/policy-matched/wrong-method");
    assertContains(warnings, "POST /admin/policy-matched-disabled/route");
    assertNotContains(warnings, "GET /admin/superadmin/guarded-policy");
    assertNotContains(information, "GET /admin/policy-matched/covered");
    assertContains(information, "POST /admin/policy-matched-disabled/route");
    verify(policies).findByAudienceIdWithRoles(42L);
  }

  @Test
  void completeCoverageReportsBothAuditsAsClean()
      throws ReflectiveOperationException {
    var global = new Audience();
    global.setId(42L);
    when(audiences.findByApp_Code("GLOBAL")).thenReturn(List.of(global));
    when(policies.findByAudienceIdWithRoles(42L))
        .thenReturn(List.of(policy(HttpMethodPolicy.GET, "/admin/policy-clean/**", true)));
    when(mappings.getHandlerMethods())
        .thenReturn(
            Map.of(
                mapping("/admin/policy-clean/covered", RequestMethod.GET),
                handler(OpenEndpoint.class, "open")));

    var logs = captureLogs(audit::auditAdminEndpoints);

    var information = messages(logs, Level.INFO);
    assertContains(information, "no se detectan endpoints potencialmente inseguros");
    assertContains(information, "todas las rutas están cubiertas por EndpointPolicy");
  }

  private static List<ILoggingEvent> captureLogs(Runnable action) {
    Logger logger = (Logger) LoggerFactory.getLogger(AdminEndpointPolicyAudit.class);
    var appender = new ListAppender<ILoggingEvent>();
    Level previousLevel = logger.getLevel();
    String testThread = Thread.currentThread().getName();
    logger.setLevel(Level.INFO);
    appender.start();
    logger.addAppender(appender);
    try {
      action.run();
      return appender.list.stream().filter(event -> event.getThreadName().equals(testThread)).toList();
    } finally {
      logger.detachAppender(appender);
      appender.stop();
      logger.setLevel(previousLevel);
    }
  }

  private static List<String> messages(List<ILoggingEvent> logs, Level level) {
    return logs.stream()
        .filter(event -> event.getLevel().equals(level))
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
  }

  private static void assertContains(List<String> messages, String expected) {
    assertTrue(messages.stream().anyMatch(message -> message.contains(expected)), expected);
  }

  private static void assertNotContains(List<String> messages, String unexpected) {
    assertFalse(messages.stream().anyMatch(message -> message.contains(unexpected)), unexpected);
  }

  private static RequestMappingInfo mapping(String path, RequestMethod... methods) {
    var builder = RequestMappingInfo.paths(path);
    return methods.length == 0 ? builder.build() : builder.methods(methods).build();
  }

  private static HandlerMethod handler(Class<?> type, String method) throws ReflectiveOperationException {
    Object bean = type.getDeclaredConstructor().newInstance();
    return new HandlerMethod(bean, type.getMethod(method));
  }

  private static EndpointPolicy policy(HttpMethodPolicy method, String path, boolean enabled) {
    return EndpointPolicy.builder().httpMethod(method).pathPattern(path).enabled(enabled).build();
  }

  static class OpenEndpoint {
    public void open() {}

    @PreAuthorize("hasRole('ADMIN')")
    public void guarded() {}
  }

  @PreAuthorize("hasRole('ADMIN')")
  static class ClassGuardedEndpoint {
    public void endpoint() {}
  }
}
