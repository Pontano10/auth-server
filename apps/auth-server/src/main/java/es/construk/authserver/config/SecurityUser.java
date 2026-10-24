package es.construk.authserver.config;

import es.construk.authserver.jpa.entity.User;
import java.time.Instant;
import java.util.List;
import lombok.Getter;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

@Getter
public class SecurityUser extends org.springframework.security.core.userdetails.User {
  private final String userId;
  private final Instant passwordChangedAt;
  private final long securityEpoch;

  public SecurityUser(User u, List<SimpleGrantedAuthority> auths) {
    super(u.getUsername(), u.getPasswordHash(), u.isEnabled(), true, true, true, auths);
    this.userId = u.getUserId();
    this.passwordChangedAt = u.getPasswordChangedAt();
    this.securityEpoch = u.getSecurityEpoch();
  }
}
