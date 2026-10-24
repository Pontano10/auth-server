package es.construk.authserver.bff;

/** Test access to package-private BFF helpers. */
public final class BffApiProxyControllerAccess {
  public static final int MAX_BODY = BffHttp.MAX_BODY_BYTES;

  private BffApiProxyControllerAccess() {}

  public static boolean safeRoute(String route) {
    return BffApiProxyController.safeRoute(route);
  }
}
