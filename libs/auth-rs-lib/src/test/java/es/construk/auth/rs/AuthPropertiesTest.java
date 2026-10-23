package es.construk.auth.rs;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthPropertiesTest {

    @Test
    void buildPolicyUrlNormalizesIssuerAndRelativePath() {
        AuthProperties props = new AuthProperties();
        props.setIssuer("https://auth.local/auth-server/");
        props.setAudience("test-api");
        props.setPolicyRelativePath("audiences/{audience}/endpoint-policies");

        String url = props.buildPolicyUrl();

        assertEquals("https://auth.local/auth-server/audiences/test-api/endpoint-policies", url);
    }

    @Test
    void buildPolicyUrlThrowsWhenIssuerOrAudienceMissing() {
        AuthProperties props = new AuthProperties();
        props.setIssuer(" ");
        props.setAudience(" ");

        assertThrows(IllegalStateException.class, props::buildPolicyUrl);
    }

    @Test
    void timeoutDefaultsAreSafe() {
        AuthProperties props = new AuthProperties();

        assertEquals(Duration.ofSeconds(2), props.getConnectTimeout());
        assertEquals(Duration.ofSeconds(5), props.getReadTimeout());
        assertEquals(Duration.ofMinutes(5), props.getPolicyCacheTtl());
    }
}
