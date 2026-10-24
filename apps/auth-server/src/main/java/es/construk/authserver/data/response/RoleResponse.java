package es.construk.authserver.data.response;

public record RoleResponse(
        Long id,
        String appCode,
        String name
) {}
