package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record PagedResponse<T>(
        List<T> items,
        long total,
        int page,
        int size
) {
    public PagedResponse {
        items = RecordCopies.immutableList(items);
    }
}

