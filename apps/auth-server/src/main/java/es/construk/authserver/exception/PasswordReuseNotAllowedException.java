package es.construk.authserver.exception;

public class PasswordReuseNotAllowedException extends RuntimeException {
    public PasswordReuseNotAllowedException(String message) {
        super(message);
    }

    public PasswordReuseNotAllowedException() {
        super("Password has be reused");
    }
}
