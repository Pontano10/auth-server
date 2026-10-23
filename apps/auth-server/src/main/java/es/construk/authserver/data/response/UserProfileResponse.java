package es.construk.authserver.data.response;

import es.construk.authserver.jpa.entity.User;
import java.time.Instant;

public record UserProfileResponse(
    String userId,
    String username,
    String email,
    boolean enabled,
    boolean requireMfa,
    String mfaMethod,
    boolean emailVerified,
    Instant emailVerifiedAt,
    long emailVersion) {
  public static UserProfileResponse from(User user) {
    return new UserProfileResponse(
        user.getUserId(),
        user.getUsername(),
        user.getEmail(),
        user.isEnabled(),
        user.isRequireMfa(),
        user.getMfaMethod(),
        user.isEmailVerified(),
        user.isEmailVerified() ? user.getEmailVerifiedAt() : null,
        user.getEmailVersion());
  }
}
