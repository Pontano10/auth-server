package es.construk.authserver.jpa.entity;

/**
 * How a client works with the person's groups (P2.22, multigrupo).
 *
 * <ul>
 *   <li>{@link #ALL}: every group in the token; {@code group:<slug>} only if the exact scope is
 *       allowed for the client. Behaviour before P2.22.
 *   <li>{@link #SWITCH}: one active group can be chosen with {@code group:<slug>} for any group the
 *       person belongs to, and changed when refreshing the token, without signing in again.
 *   <li>{@link #CHOOSE}: like {@link #SWITCH} and, when the person has several groups and the
 *       request names none, the sign-in asks which one to use.
 * </ul>
 */
public enum GroupMode {
  ALL,
  SWITCH,
  CHOOSE;

  public boolean selectable() {
    return this != ALL;
  }
}
