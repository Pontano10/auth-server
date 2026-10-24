package es.construk.authserver.web;

/** Distributed request lock used before the OP HttpSession is materialized. */
public interface AuthorizationSessionLock {
  Lease acquire(String sessionId);

  interface Lease extends AutoCloseable {
    @Override
    void close();
  }
}
