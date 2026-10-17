package es.construk.authserver.exception;

import lombok.Getter;

@Getter
public class OAuthClientAuthException extends RuntimeException {
    private final String code = "invalid_client";
    public OAuthClientAuthException() { super("invalid_client"); }
}
