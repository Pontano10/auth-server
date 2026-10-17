package es.construk.authserver.config;

import es.construk.authserver.service.MfaService;
import es.construk.authserver.service.mail.IdentityMailService;
import jakarta.servlet.http.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.context.annotation.*;

/** Servlet removal events cover flow resets, cancellation and real session invalidation. */
@Configuration(proxyBeanMethods = false)
public class NotificationSessionLifecycle {
  @Bean
  ServletListenerRegistrationBean<Listener> notificationSessionListener(IdentityMailService mail) {
    return new ServletListenerRegistrationBean<>(new Listener(mail));
  }

  @RequiredArgsConstructor
  @Slf4j
  public static class Listener implements HttpSessionAttributeListener {
    private final IdentityMailService mail;

    @Override
    public void attributeRemoved(HttpSessionBindingEvent event) {
      cancel(event);
    }

    @Override
    public void attributeReplaced(HttpSessionBindingEvent event) {
      cancel(event);
    }

    private void cancel(HttpSessionBindingEvent event) {
      if ((event.getName().equals(MfaService.ATTR_NOTIFICATION)
              || event.getName().endsWith("." + MfaService.ATTR_NOTIFICATION))
          && event.getValue() instanceof String id) {
        try {
          mail.cancel(id);
        } catch (RuntimeException ex) {
          log.error("Could not cancel removed MFA notification");
        }
      }
    }
  }
}
