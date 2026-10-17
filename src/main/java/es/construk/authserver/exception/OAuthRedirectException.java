package es.construk.authserver.exception;

import lombok.Getter;

@Getter
public class OAuthRedirectException extends RuntimeException {
    private final String code;
    private final String redirectUri;
    private final String state;

    public OAuthRedirectException(String code, String redirectUri, String state) {
        super(code + " - " + redirectUri + " - " + state);
        this.code = code;
        this.redirectUri = redirectUri;
        this.state = state;
    }
}
