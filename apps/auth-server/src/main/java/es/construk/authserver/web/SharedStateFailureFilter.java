package es.construk.authserver.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Converts shared-database outages to a safe 503 and never falls back to node-local permissions. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SharedStateFailureFilter extends OncePerRequestFilter {
  private static final Logger log = LoggerFactory.getLogger(SharedStateFailureFilter.class);

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    try {
      chain.doFilter(request, response);
    } catch (DataAccessException ex) {
      log.warn("Shared authentication state is unavailable; request rejected");
      if (response.isCommitted()) throw ex;
      response.resetBuffer();
      response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
      response.setHeader("Retry-After", "1");
      response.setHeader("Cache-Control", "no-store");
      response.setContentType("application/json");
      response.getWriter().write("{\"error\":\"temporarily_unavailable\"}");
    }
  }
}
