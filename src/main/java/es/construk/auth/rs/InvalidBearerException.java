package es.construk.auth.rs;

/** The bearer is not an acceptable access token for this resource server. */
public class InvalidBearerException extends Exception {

  public InvalidBearerException(String message) {
    super(message);
  }

  public InvalidBearerException(String message, Throwable cause) {
    super(message, cause);
  }
}
