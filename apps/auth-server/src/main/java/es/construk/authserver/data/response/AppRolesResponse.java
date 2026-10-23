package es.construk.authserver.data.response;

import java.util.List;

public record AppRolesResponse(
        String appCode,
        List<String> roles
) {}
