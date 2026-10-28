package es.construk.authserver.data.response;

import java.time.Instant;

public record PersonalDataResponse(
    String displayName,
    String phone,
    String jobTitle,
    String locale,
    String timeZone,
    boolean hasPhoto,
    Instant updatedAt) {}
