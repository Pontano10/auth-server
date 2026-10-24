package es.construk.authserver.web;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.Set;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/** Basic credentials may be cached by browsers: reject cross-site use and browser form writes. */
public class BasicApiRequestFilter extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if ("cross-site".equals(request.getHeader("Sec-Fetch-Site"))) {
      response.sendError(403);
      return;
    }
    if (!Set.of("GET", "HEAD", "OPTIONS").contains(request.getMethod())) {
      try {
        if (request.getContentType() == null
            || !MediaType.APPLICATION_JSON.isCompatibleWith(
                MediaType.parseMediaType(request.getContentType()))) {
          response.sendError(415);
          return;
        }
      } catch (IllegalArgumentException ex) {
        response.sendError(415);
        return;
      }
    }
    chain.doFilter(request, response);
  }
}
