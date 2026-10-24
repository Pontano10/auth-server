package es.construk.authserver.web;

import es.construk.authserver.config.OidcProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class SecurityHeadersFilter extends OncePerRequestFilter {
  private final String contentSecurityPolicy;

  public SecurityHeadersFilter(OidcProperties properties) {
    // Chromium also checks form-action on the OAuth redirect chain after a form POST.
    // Origins are validated by OidcProperties; never derive them from request parameters.
    String origins = String.join(" ", properties.getAllowedOrigins());
    contentSecurityPolicy =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'"
            + " data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors"
            + " 'none'; form-action 'self'" + (origins.isEmpty() ? "" : " " + origins);
  }
  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    response.setHeader(
        "Content-Security-Policy",
        contentSecurityPolicy);
    // Form POSTs need their real Origin for CORS; never disclose paths or query parameters.
    response.setHeader("Referrer-Policy", "strict-origin");
    response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Pragma", "no-cache");
    chain.doFilter(request, response);
  }
}
