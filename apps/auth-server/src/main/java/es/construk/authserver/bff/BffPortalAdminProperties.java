package es.construk.authserver.bff;

import es.construk.authserver.util.OAuthUris;
import java.net.URI;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration of the portal-admin BFF (ADR 0018). The BFF is an external RP of this OP: it has
 * its own client, issuer and origin, and stays disabled while no client secret is configured.
 */
@Configuration
@ConfigurationProperties(prefix = "bff.portal-admin")
@Getter
@Setter
public class BffPortalAdminProperties {
  public static final String PATH = "/bff/portal-admin";

  private String issuer;
  private String clientId = "portal-admin-bff";
  private String clientSecret;
  private String origin;
  /** Optional internal origin for OP requests; protocol URLs continue to use {@code issuer}. */
  private String backchannelOrigin;
  private long idleTimeoutSeconds = 1_800;
  private long absoluteTimeoutSeconds = 28_800;

  public boolean isEnabled() {
    return clientSecret != null && !clientSecret.isBlank();
  }

  /** Public URL prefix of the BFF routes: the OP issuer path plus {@link #PATH}. */
  public String baseUrl() {
    return origin + URI.create(issuer).getRawPath() + PATH;
  }

  public String redirectUri() {
    return baseUrl() + "/callback";
  }

  public String backchannelLogoutUri() {
    return baseUrl() + "/backchannel-logout";
  }

  public String postLogoutRedirectUri() {
    return origin + URI.create(issuer).getRawPath() + "/portal-admin/login";
  }

  /** Fails closed on an enabled but incomplete or inconsistent configuration. */
  public void validate(String opIssuer) {
    if (!isEnabled()) return;
    if (issuer == null || !issuer.equals(opIssuer))
      throw new IllegalArgumentException("bff.portal-admin.issuer must equal oidc.issuer");
    if (clientId == null || !clientId.matches("[A-Za-z0-9._-]{1,64}"))
      throw new IllegalArgumentException("bff.portal-admin.client-id is invalid");
    if (clientSecret.length() < 32)
      throw new IllegalArgumentException("bff.portal-admin.client-secret needs 32+ characters");
    if (!OAuthUris.isSafeRedirect(origin)
        || (!origin.startsWith("https://") && !origin.startsWith("http://")))
      throw new IllegalArgumentException("bff.portal-admin.origin is invalid");
    URI uri = URI.create(origin);
    if ((uri.getRawPath() != null && !uri.getRawPath().isEmpty())
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null)
      throw new IllegalArgumentException(
          "bff.portal-admin.origin must contain only scheme, host and port");
    if (backchannelOrigin != null && !backchannelOrigin.isBlank()) {
      URI backchannel = URI.create(backchannelOrigin);
      if ((!"https".equals(backchannel.getScheme()) && !"http".equals(backchannel.getScheme()))
          || backchannel.getHost() == null
          || backchannel.getRawUserInfo() != null
          || (backchannel.getRawPath() != null && !backchannel.getRawPath().isEmpty())
          || backchannel.getRawQuery() != null
          || backchannel.getRawFragment() != null)
        throw new IllegalArgumentException(
            "bff.portal-admin.backchannel-origin must contain only scheme, host and port");
    }
    if (idleTimeoutSeconds < 60 || idleTimeoutSeconds > 86_400)
      throw new IllegalArgumentException(
          "bff.portal-admin.idle-timeout-seconds must be between 60 and 86400");
    if (absoluteTimeoutSeconds < idleTimeoutSeconds || absoluteTimeoutSeconds > 86_400)
      throw new IllegalArgumentException(
          "bff.portal-admin.absolute-timeout-seconds must be between the idle timeout and 86400");
  }
}
