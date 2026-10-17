package es.construk.authserver.exception;

/** Reject replay while committing revocation of the authorization derived from that code. */
public class AuthorizationCodeReuseException extends OAuthJsonException {
  public AuthorizationCodeReuseException() {
    super("invalid_grant");
  }
}
