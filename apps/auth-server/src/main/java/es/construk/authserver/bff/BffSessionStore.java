package es.construk.authserver.bff;

import java.util.Optional;
import java.util.function.UnaryOperator;

/**
 * Store of BFF sessions keyed by the hash of the browser identifier. In memory in BFF-02; shared and
 * encrypted in CLU-01 (ADR 0018).
 */
public interface BffSessionStore {

  /**
   * Live portal sessions one account may keep (P1.5, 09-12-2026). A new sign-in beyond it closes
   * that account's oldest session, so one account cannot fill the global capacity and lock everyone
   * else out of the portal.
   */
  int MAX_SESSIONS_PER_SUBJECT = 10;

  /**
   * Stores a new session and returns the raw identifier for the cookie. The subject's oldest
   * sessions beyond {@link #MAX_SESSIONS_PER_SUBJECT} end first.
   */
  String create(BffSession session);

  /** Returns the live session and refreshes its idle timer; expired sessions are removed. */
  Optional<BffSession> find(String rawId);

  /** Replaces the identifier of a live session; the old one stops working at once. */
  Optional<String> rotate(String rawId);

  /** Applies a change to a live session, such as new tokens after a refresh. */
  Optional<BffSession> update(String rawId, UnaryOperator<BffSession> change);

  void delete(String rawId);

  /** Destroys every session bound to an OP session id (back-channel logout); returns the count. */
  int deleteBySid(String sid);

  /** Destroys every session of a subject (back-channel logout without sid); returns the count. */
  int deleteBySub(String sub);
}
