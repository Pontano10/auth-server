package es.construk.authserver.controller;

import es.construk.authserver.data.response.AdminMeResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_GLOBAL_superadmin','ROLE_GLOBAL_admin')")
public class AdminMeController {

    @GetMapping("/me")
    public AdminMeResponse me(Authentication authentication) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(a -> a.getAuthority())
                .toList();
        return new AdminMeResponse(authentication.getName(), authorities);
    }
}

