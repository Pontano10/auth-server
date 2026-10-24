package es.construk.authserver.service;

import es.construk.authserver.config.SecurityUser;
import es.construk.authserver.jpa.repository.UserRepository;
import es.construk.authserver.jpa.repository.UserRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
class JpaUserDetailsService implements UserDetailsService {
    private final UserRepository repo;
    private final UserRoleRepository userRoleRepository;

    @Transactional(readOnly = true)
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        var u = repo.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException(username));
        var roles = userRoleRepository.findByIdUserId(u.getUserId());
        var auths = roles.stream()
                .map(ur -> "ROLE_" + ur.getRole().getApp().getCode() + "_" + ur.getRole().getName())
                .map(SimpleGrantedAuthority::new)
                .toList();
        return new SecurityUser(u,auths);
    }
}
