package es.construk.authserver.data.response;

public record AudienceResponse(
        Long id,
        String appCode,
        String aud,
        String description
) {}

