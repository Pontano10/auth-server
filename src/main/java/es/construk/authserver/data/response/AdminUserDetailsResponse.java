package es.construk.authserver.data.response;

import java.util.List;

public record AdminUserDetailsResponse(
        UserProfileResponse profile,
        List<AppRolesResponse> rolesByApp,
        List<UserAppStateResponse> appStates
) {}

