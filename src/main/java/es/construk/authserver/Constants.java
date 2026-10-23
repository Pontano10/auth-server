package es.construk.authserver;

public class Constants {
    public static class AuthServer {
        private final static String BASE_NAME = "/auth-server";
        public final static String BASE_PATH = BASE_NAME;
        public final static String WELL_KNOWN_OPENID_CONFIGURATION = "/.well-known/openid-configuration";
        public final static String AUTHORIZE = "/authorize";
        public final static String PUSHED_AUTHORIZATION_REQUEST = "/par";
        public final static String TOKEN = "/token";
        public final static String USERINFO = "/userinfo";
        public final static String JWKS = "/jwks";
        public final static String REVOKE = "/revoke";
        public final static String INTROSPECT = "/introspect";
        public final static String LOGOUT = "/logout";
    }
}
