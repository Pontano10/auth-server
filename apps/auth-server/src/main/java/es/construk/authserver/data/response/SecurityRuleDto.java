package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record SecurityRuleDto(
        String pathPattern,
        String httpMethod,           // "GET", "POST", ...
        List<String> authorities     // ["ROLE_SUPERADMIN", "ROLE_ADMIN", "ROLE_USER", ...]
) {
    public SecurityRuleDto {
        authorities = RecordCopies.immutableList(authorities);
    }
}
