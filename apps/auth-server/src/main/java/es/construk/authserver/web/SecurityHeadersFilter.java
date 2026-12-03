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
  static final java.util.Set<String> OPENER_POLICIES =
      java.util.Set.of("same-origin", "same-origin-allow-popups", "unsafe-none");
  private final String contentSecurityPolicy;
  private final String openerPolicy;

  public SecurityHeadersFilter(OidcProperties properties) {
    this(properties, "same-origin");
  }

  /**
   * @param openerPolicy ASVS 3.4.8: {@code same-origin} by default; {@code unsafe-none} only for a
   *     client that opens the login in a popup and needs {@code window.opener} afterwards.
   */
  @org.springframework.beans.factory.annotation.Autowired
  public SecurityHeadersFilter(
      OidcProperties properties,
      @org.springframework.beans.factory.annotation.Value(
              "${auth.security.cross-origin-opener-policy:same-origin}")
          String openerPolicy) {
    String policy = openerPolicy == null ? "" : openerPolicy.trim().toLowerCase(java.util.Locale.ROOT);
    if (!OPENER_POLICIES.contains(policy))
      throw new IllegalStateException(
          "auth.security.cross-origin-opener-policy must be one of " + OPENER_POLICIES);
    this.openerPolicy = policy;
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
    // ASVS 3.4.7: browsers report violations to CspReportController (same origin, no CORS).
    response.setHeader(
        "Content-Security-Policy",
        contentSecurityPolicy
            + "; report-uri "
            + request.getContextPath()
            + es.construk.authserver.controller.CspReportController.REPORT_PATH);
    // Form POSTs need their real Origin for CORS; never disclose paths or query parameters.
    response.setHeader("Referrer-Policy", "strict-origin");
    response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    response.setHeader("X-Content-Type-Options", "nosniff");
    // ASVS 3.4.8 and 3.5.8: no shared window with other origins, no cross-site embedding.
    response.setHeader("Cross-Origin-Opener-Policy", openerPolicy);
    response.setHeader("Cross-Origin-Resource-Policy", "same-site");
    String cache = staticCachePolicy(request);
    if (cache == null) {
      response.setHeader("Cache-Control", "no-store");
      response.setHeader("Pragma", "no-cache");
    } else {
      response.setHeader("Cache-Control", cache);
    }
    chain.doFilter(request, response);
  }

  /**
   * The login pages' public files (styles, scripts, fonts, logo) may be kept by the browser, so a
   * returning user does not download them again on every sign-in. Fonts never change under the same
   * name: one year. Scripts, styles and the deployment branding keep their names across releases,
   * so the browser must ask first ({@code no-cache}); {@link StaticEtagConfig} answers 304 when the
   * content is the same. Everything else (pages, API answers, tokens) stays {@code no-store}.
   */
  static String staticCachePolicy(HttpServletRequest request) {
    String method = request.getMethod();
    if (!"GET".equals(method) && !"HEAD".equals(method)) return null;
    String path = request.getRequestURI().substring(request.getContextPath().length());
    if (path.contains("..") || path.contains("//")) return null;
    if (path.startsWith("/assets/fonts/") && path.endsWith(".woff2"))
      return "public, max-age=31536000, immutable";
    if (STATIC_FILE.matcher(path).matches()) return "no-cache";
    return null;
  }

  private static final java.util.regex.Pattern STATIC_FILE =
      java.util.regex.Pattern.compile("/assets/[a-z0-9-]+\\.(js|css|json)|/construk\\.svg");
}
