package es.construk.authserver.data.internal;

import org.springframework.security.core.GrantedAuthority;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record TokenIntrospectionResult(
        boolean active,
        String tokenType,
        String sub,
        String clientId,
        String scope,        // "openid profile email"
        Instant exp,
        Instant iat,
        String audience,     // aud claim for resource servers
        Map<String, Object> claims,       // user claims or service-principal claims
        List<String> scopesList,          // ["openid","profile","email",...]
        List<GrantedAuthority> authorities
) {}
