package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.controller.AppBrandingController;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.util.OAuthUris;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Acciones de cuenta iniciadas por una aplicación (P2.27): la aplicación envía a la persona a la
 * sección de su perfil en Auth Server (contraseña, MFA, passkeys, correo…) y Auth Server le ofrece
 * volver. Solo para clientes con el scope {@code account} y solo a una dirección del mismo origen
 * que una de sus redirecciones registradas: no hay redirección abierta.
 */
@Service
@RequiredArgsConstructor
public class AccountActionService {
  /** Acción pedida por la aplicación → pestaña del perfil en el portal. */
  public static final Map<String, String> ACTIONS =
      Map.of(
          "profile", "personal",
          "email", "email",
          "password", "security",
          "mfa", "security",
          "passkeys", "passkeys",
          "sessions", "sessions",
          "consents", "consents",
          "privacy", "privacy");

  public record ReturnTarget(String url, String clientId, Map<String, Object> branding) {}

  private final ClientRepository clients;
  private final OidcProperties oidc;

  /** Dirección del perfil en el portal con los datos para volver, o vacío si algo no encaja. */
  @Transactional(readOnly = true)
  public Optional<String> portalUrl(String action, String clientId, String returnTo) {
    String tab = action == null ? null : ACTIONS.get(action.toLowerCase(Locale.ROOT));
    if (tab == null) return Optional.empty();
    return returnTarget(clientId, returnTo)
        .map(
            t ->
                oidc.getIssuer()
                    + "/portal-admin/app/self?tab="
                    + tab
                    + "&client_id="
                    + encode(t.clientId())
                    + "&return_to="
                    + encode(t.url()));
  }

  @Transactional(readOnly = true)
  public Optional<ReturnTarget> returnTarget(String clientId, String returnTo) {
    if (clientId == null || clientId.length() > 255 || returnTo == null) return Optional.empty();
    Client client = clients.findById(clientId).orElse(null);
    if (client == null
        || client.getApp() == null
        || "GLOBAL".equals(client.getApp().getCode())
        || client.getAllowedScopes().stream()
            .noneMatch(s -> AccountAccessService.SCOPE.equals(s.getScope()))) return Optional.empty();
    String origin = webOrigin(returnTo);
    if (origin == null) return Optional.empty();
    boolean registered =
        Stream.concat(
                client.getRedirectUris().stream().map(r -> r.getUri()),
                client.getPostLogoutRedirectUris().stream().map(r -> r.getUri()))
            .map(AccountActionService::webOrigin)
            .anyMatch(origin::equals);
    if (!registered) return Optional.empty();
    return Optional.of(
        new ReturnTarget(returnTo, clientId, AppBrandingController.publicView(client.getApp())));
  }

  /** {@code scheme://host[:port]} of an http(s) address safe as a redirect, else null. */
  static String webOrigin(String value) {
    if (!OAuthUris.isSafeRedirect(value)) return null;
    try {
      URI uri = URI.create(value);
      String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
      if (!scheme.equals("https") && !scheme.equals("http")) return null;
      return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
