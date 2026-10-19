package es.construk.auth.rs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class BearerSettingsTest {

    private static AuthProperties props(BearerMode mode) {
        AuthProperties props = new AuthProperties();
        props.setIssuer("https://auth.local/auth-server/");
        props.setAudience("test-api");
        props.setClientId("rs");
        props.setClientSecret("secret");
        props.getBearer().setMode(mode);
        return props;
    }

    @Test
    void noneKeepsTheApplicationInChargeAndNeedsNothing() {
        AuthProperties props = new AuthProperties();
        assertEquals(BearerMode.NONE, props.resolveBearer().mode());
        props.setBearer(null);
        assertEquals(BearerMode.NONE, props.resolveBearer().mode());
        props.setBearer(new AuthProperties.Bearer());
        props.getBearer().setMode(null);
        assertEquals(BearerMode.NONE, props.resolveBearer().mode());
    }

    @Test
    void introspectionDefaultsToTheIssuerEndpointAndAudience() {
        BearerSettings s = props(BearerMode.INTROSPECTION).resolveBearer();
        assertEquals(URI.create("https://auth.local/auth-server/introspect"), s.introspectionUri());
        assertEquals("test-api", s.audience());
        assertEquals("https://auth.local/auth-server/", s.issuer());
        assertEquals(Duration.ofSeconds(60), s.clockSkew());
        assertNull(s.jwksUri());
        assertTrue(s.jwtAlgorithms().isEmpty());
    }

    @Test
    void introspectionNeedsTheConfidentialClient() {
        AuthProperties props = props(BearerMode.INTROSPECTION);
        props.setClientSecret(" ");
        assertThrows(IllegalStateException.class, props::resolveBearer);
        props.setClientSecret("secret");
        props.setClientId(null);
        assertThrows(IllegalStateException.class, props::resolveBearer);
    }

    @Test
    void endpointsMustStayOnTheIssuerOrigin() {
        AuthProperties props = props(BearerMode.INTROSPECTION);
        for (String bad : List.of(
                "https://evil.example/introspect",
                "http://auth.local/introspect",
                "https://auth.local:8443/introspect",
                "https://user@auth.local/introspect",
                "ftp://auth.local/introspect",
                "not a uri")) {
            props.getBearer().setIntrospectionUri(bad);
            assertThrows(IllegalStateException.class, props::resolveBearer, bad);
        }
        props.getBearer().setIntrospectionUri(" https://auth.local/custom/introspect ");
        assertEquals(URI.create("https://auth.local/custom/introspect"),
                props.resolveBearer().introspectionUri());
    }

    @Test
    void jwtAcceptsOnlyTheAccessTokenProfile() {
        AuthProperties props = props(BearerMode.JWT);
        props.getBearer().setAudience(" orders ");
        BearerSettings s = props.resolveBearer();
        assertEquals("at+jwt", s.jwtType());
        assertEquals(List.of("RS256", "ES256", "PS256"), s.jwtAlgorithms());
        assertEquals("orders", s.audience());
        assertNull(s.jwksUri());
        assertNull(s.introspectionUri());

        props.getBearer().setJwksUri("https://auth.local/auth-server/jwks");
        props.getBearer().setJwtAlgorithms(Arrays.asList(" ES256", "ES256"));
        s = props.resolveBearer();
        assertEquals(URI.create("https://auth.local/auth-server/jwks"), s.jwksUri());
        assertEquals(List.of("ES256"), s.jwtAlgorithms());
    }

    @Test
    void jwtRejectsSymmetricNoneOrEmptyAlgorithms() {
        AuthProperties props = props(BearerMode.JWT);
        for (List<String> bad : List.of(
                List.of("HS256"), List.of("none"), List.of("RS256", "HS512"), List.<String>of())) {
            props.getBearer().setJwtAlgorithms(bad);
            assertThrows(IllegalStateException.class, props::resolveBearer, bad.toString());
        }
        props.getBearer().setJwtAlgorithms(Arrays.asList("RS256", null));
        assertThrows(IllegalStateException.class, props::resolveBearer);
        props.getBearer().setJwtAlgorithms(null);
        assertThrows(IllegalStateException.class, props::resolveBearer);
    }

    @Test
    void jwtRejectsAForeignJwksUri() {
        AuthProperties props = props(BearerMode.JWT);
        props.getBearer().setJwksUri("https://cdn.example/jwks");
        assertThrows(IllegalStateException.class, props::resolveBearer);
    }

    @Test
    void issuerAudienceAndSkewAreRequiredAndBounded() {
        AuthProperties props = props(BearerMode.JWT);
        props.setIssuer(null);
        assertThrows(IllegalStateException.class, props::resolveBearer);
        props.setIssuer("http://auth.example");
        assertThrows(IllegalStateException.class, props::resolveBearer);

        props = props(BearerMode.JWT);
        props.setAudience(null);
        assertThrows(IllegalStateException.class, props::resolveBearer);

        props = props(BearerMode.JWT);
        props.getBearer().setClockSkew(Duration.ofMinutes(6));
        assertThrows(IllegalStateException.class, props::resolveBearer);
        props.getBearer().setClockSkew(Duration.ofSeconds(-1));
        assertThrows(IllegalStateException.class, props::resolveBearer);
        props.getBearer().setClockSkew(null);
        assertEquals(Duration.ofSeconds(60), props.resolveBearer().clockSkew());
        props.getBearer().setClockSkew(Duration.ZERO);
        assertEquals(Duration.ZERO, props.resolveBearer().clockSkew());
    }

    @Test
    void loopbackHttpIssuerIsAllowedForDevelopment() {
        AuthProperties props = props(BearerMode.INTROSPECTION);
        props.setIssuer("http://localhost:9000/auth-server");
        assertEquals(URI.create("http://localhost:9000/auth-server/introspect"),
                props.resolveBearer().introspectionUri());
    }

    @Test
    void configurationBeanFailsFastOnAnUnsafeProfile() {
        AuthProperties props = props(BearerMode.JWT);
        props.getBearer().setJwtAlgorithms(List.of("HS256"));
        assertThrows(IllegalStateException.class,
                () -> new AuthRsConfiguration().authBearerSettings(props));
    }

    @Test
    void contractValuesAreImmutable() {
        VerifiedBearer bearer = new VerifiedBearer(
                "u1", "c1", List.of("test-api"), Set.of("read"), null, Map.of("k", "v"));
        assertThrows(UnsupportedOperationException.class, () -> bearer.audiences().add("x"));
        VerifiedBearer empty = new VerifiedBearer(null, "c1", null, null, null, null);
        assertTrue(empty.audiences().isEmpty() && empty.scopes().isEmpty() && empty.claims().isEmpty());
        BearerSettings s = new BearerSettings(BearerMode.NONE, null, null, null, null, null, null, null);
        assertTrue(s.jwtAlgorithms().isEmpty());

        ResourceOwnershipCheck<String> own = (b, owner) -> owner.equals(b.subject());
        assertTrue(own.isAllowed(bearer, "u1"));
        EndpointPolicySource source = List::of;
        assertTrue(source.currentRules().isEmpty());
        BearerTokenValidator reject = token -> { throw new InvalidBearerException("bad", new RuntimeException()); };
        assertThrows(InvalidBearerException.class, () -> reject.validate("x"));
        assertEquals("bad", new InvalidBearerException("bad").getMessage());
    }
}
