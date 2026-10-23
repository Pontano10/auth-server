package es.construk.authserver.controller;

import es.construk.authserver.data.request.AppCreateRequest;
import es.construk.authserver.data.request.AppUpdateRequest;
import es.construk.authserver.data.response.AppResponse;
import es.construk.authserver.service.AdminAppService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminAppController {

    private final AdminAppService adminAppService;

    @GetMapping("/apps")
    public List<AppResponse> listApps() {
        return adminAppService.listApps();
    }

    @GetMapping("/apps/{code}")
    public AppResponse getApp(@PathVariable String code) {
        return adminAppService.getApp(code);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PostMapping("/superadmin/apps")
    public AppResponse createApp(@Valid @RequestBody AppCreateRequest request) {
        return adminAppService.createApp(request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @PutMapping("/superadmin/apps/{code}")
    public AppResponse updateApp(@PathVariable String code, @Valid @RequestBody AppUpdateRequest request) {
        return adminAppService.updateApp(code, request);
    }

    @PreAuthorize("hasAuthority('ROLE_GLOBAL_superadmin')")
    @DeleteMapping("/superadmin/apps/{code}")
    public void deleteApp(@PathVariable String code) {
        adminAppService.deleteApp(code);
    }
}
