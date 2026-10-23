package es.construk.authserver.web;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpSession;
import java.util.Collections;
import java.util.Enumeration;

/** Namespace a factor challenge by authorization transaction, sharing the actual session lock. */
public final class FlowSession implements HttpSession {
  private final HttpSession delegate;
  private final String prefix;

  public FlowSession(HttpSession delegate, String transactionId) {
    this.delegate = delegate;
    this.prefix = "flow." + transactionId + ".";
  }

  public static HttpSession lock(HttpSession session) {
    return session instanceof FlowSession flow ? flow.delegate : session;
  }

  public Object getAttribute(String name) {
    return delegate.getAttribute(prefix + name);
  }

  public void setAttribute(String name, Object value) {
    delegate.setAttribute(prefix + name, value);
  }

  public void removeAttribute(String name) {
    delegate.removeAttribute(prefix + name);
  }

  public Enumeration<String> getAttributeNames() {
    return Collections.enumeration(
        Collections.list(delegate.getAttributeNames()).stream()
            .filter(n -> n.startsWith(prefix))
            .map(n -> n.substring(prefix.length()))
            .toList());
  }

  public long getCreationTime() {
    return delegate.getCreationTime();
  }

  public String getId() {
    return delegate.getId();
  }

  public long getLastAccessedTime() {
    return delegate.getLastAccessedTime();
  }

  public ServletContext getServletContext() {
    return delegate.getServletContext();
  }

  public void setMaxInactiveInterval(int interval) {
    delegate.setMaxInactiveInterval(interval);
  }

  public int getMaxInactiveInterval() {
    return delegate.getMaxInactiveInterval();
  }

  public void invalidate() {
    delegate.invalidate();
  }

  public boolean isNew() {
    return delegate.isNew();
  }
}
