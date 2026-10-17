package es.construk.authserver.exception;

public class NotImplementedException extends RuntimeException{
    public NotImplementedException() {
        super("Método no implementado");
    }

    public NotImplementedException(String message) {
        super(message);
    }
}
