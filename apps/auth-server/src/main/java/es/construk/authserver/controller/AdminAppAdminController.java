package es.construk.authserver.controller;

import es.construk.authserver.data.request.AppAdminUsersUpdateRequest;
import es.construk.authserver.data.response.UserProfileResponse;
import es.construk.authserver.service.AdminAppAdminService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/admin/superadmin")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
public class AdminAppAdminController {

    private final AdminAppAdminService adminAppAdminService;

    private final es.construk.authserver.service.PrivilegedStepUp stepUp;

    @GetMapping("/apps/{appCode}/admin-users")
    public List<UserProfileResponse> listAppAdmins(@PathVariable String appCode) {
        return adminAppAdminService.listAppAdminUsers(appCode);
    }

    @PutMapping("/apps/{appCode}/admin-users")
    public List<UserProfileResponse> setAppAdmins(@PathVariable String appCode,
                                                  @RequestBody AppAdminUsersUpdateRequest request) {
        return stepUp.execute(
                "APP_ADMINS_SET", () -> adminAppAdminService.setAppAdminUsers(appCode, request));
    }

    @GetMapping("/admin-users")
    public List<UserProfileResponse> searchAdminUsers(@RequestParam(required = false) String q,
                                                      @RequestParam(defaultValue = "20") int size) {
        return adminAppAdminService.searchGlobalAdminUsers(q, size);
    }
}

