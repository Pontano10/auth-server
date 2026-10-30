package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

public record AdminUserDetailsResponse(
        UserProfileResponse profile,
        List<AppRolesResponse> rolesByApp,
        List<UserAppStateResponse> appStates
) {
    public AdminUserDetailsResponse {
        rolesByApp = RecordCopies.immutableList(rolesByApp);
        appStates = RecordCopies.immutableList(appStates);
    }
}

