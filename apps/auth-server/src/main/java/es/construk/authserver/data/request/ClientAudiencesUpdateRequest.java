package es.construk.authserver.data.request;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record ClientAudiencesUpdateRequest(
        List<Long> audienceIds
) {
    public ClientAudiencesUpdateRequest {
        audienceIds = RecordCopies.immutableList(audienceIds);
    }
}

