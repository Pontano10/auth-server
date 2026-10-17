package es.construk.authserver.exception;

public class PasswordExpiredException extends RuntimeException {
    public PasswordExpiredException(String message) {
        super(message);
    }

    public PasswordExpiredException() {
        super("Password has expired");
    }
}
