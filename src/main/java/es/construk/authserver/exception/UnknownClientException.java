package es.construk.authserver.exception;

/** A client disappeared between authorization validation and an interactive security check. */
public final class UnknownClientException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public UnknownClientException() {
    super("Authorization client is unavailable");
  }
}
