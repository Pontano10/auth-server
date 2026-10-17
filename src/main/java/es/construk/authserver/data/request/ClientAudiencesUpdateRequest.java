package es.construk.authserver.data.request;

import java.util.List;

public record ClientAudiencesUpdateRequest(
        List<Long> audienceIds
) {}

