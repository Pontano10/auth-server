package es.construk.authserver.exception;

import lombok.Getter;

@Getter
public class OAuthJsonException extends RuntimeException {
    private final String code;

    public OAuthJsonException(String code) {
        super(code);
        this.code = code;
    }
}
