package es.construk.authserver.exception;

/** The rejection must commit the revocation of the compromised user's client sessions. */
public class RefreshTokenReuseException extends OAuthJsonException {
  public RefreshTokenReuseException() {
    super("invalid_grant");
  }
}
