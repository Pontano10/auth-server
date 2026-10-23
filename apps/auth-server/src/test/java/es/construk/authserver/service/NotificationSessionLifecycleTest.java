package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.NotificationSessionLifecycle;
import es.construk.authserver.service.mail.IdentityMailService;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.net.*;
import java.net.http.*;
import java.nio.file.Path;
import org.apache.catalina.startup.Tomcat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NotificationSessionLifecycleTest {
  @Test
  void realServletRemovalReplacementAndInvalidationCancelTheCorrectValue(@TempDir Path directory)
      throws Exception {
    var mail = mock(IdentityMailService.class);
    var tomcat = new Tomcat();
    tomcat.setBaseDir(directory.resolve("tomcat").toString());
    tomcat.setPort(0);
    tomcat.getConnector().setProperty("address", "127.0.0.1");
    var context = tomcat.addContext("", directory.toString());
    ((org.apache.catalina.core.StandardContext) context)
        .addApplicationEventListener(new NotificationSessionLifecycle.Listener(mail));
    Tomcat.addServlet(
        context,
        "session-fixture",
        new HttpServlet() {
          @Override
          protected void doGet(HttpServletRequest request, HttpServletResponse response)
              throws IOException {
            var session = request.getSession();
            String name = "flow.fixture.mfa.notification";
            switch (request.getParameter("action")) {
              case "set" -> session.setAttribute(name, "old");
              case "replace" -> session.setAttribute(name, "new");
              case "remove" -> session.removeAttribute(name);
              case "invalidate" -> session.invalidate();
              default -> throw new IllegalArgumentException();
            }
            response.setStatus(204);
          }
        });
    context.addServletMappingDecoded("/session", "session-fixture");
    try {
      tomcat.start();
      URI base =
          URI.create(
              "http://127.0.0.1:" + tomcat.getConnector().getLocalPort() + "/session?action=");
      try (var browser = HttpClient.newBuilder().cookieHandler(new CookieManager()).build()) {
        for (String action : new String[] {"set", "replace", "remove", "set", "invalidate"}) {
          var response =
              browser.send(
                  HttpRequest.newBuilder(URI.create(base + action)).GET().build(),
                  HttpResponse.BodyHandlers.discarding());
          assertEquals(204, response.statusCode());
        }
      }
      verify(mail, times(2)).cancel("old");
      verify(mail).cancel("new");
      verifyNoMoreInteractions(mail);
    } finally {
      tomcat.stop();
      tomcat.destroy();
    }
  }
}
