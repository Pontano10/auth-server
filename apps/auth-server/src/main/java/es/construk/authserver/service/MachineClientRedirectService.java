package es.construk.authserver.service;

import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.client.ClientPostLogoutRedirectUri;
import es.construk.authserver.jpa.entity.client.ClientRedirectUri;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.net.IDN;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * P2.31 (AFORIA AF-6): a machine client adds and removes exact redirect and post-logout URIs of
 * the clients of its own application, for example the own domain of each customer. A foreign
 * redirect would divert the sign-in, so the rules are stricter than in the portal: HTTPS only,
 * a DNS host (no IP literal, no userinfo, no fragment, no query), at most {@code
 * oidc.machine-redirects-per-client} per list, never the last redirect of a client that signs
 * people in and never on a pairwise client (adding a host would change the subjects it issues).
 * A client of another application and one that does not exist give the same 404.
 */
@Service
@Transactional
public class MachineClientRedirectService {
  public enum Kind {
    LOGIN,
    LOGOUT
  }

  public record RedirectsView(String clientId, List<String> redirectUris, List<String> postLogoutRedirectUris) {}

  private static final Pattern HOST =
      Pattern.compile("^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$");

  private final ClientRepository clients;
  private final AuditLogService audit;
  private final int maxPerClient;

  public MachineClientRedirectService(
      ClientRepository clients,
      AuditLogService audit,
      @Value("${oidc.machine-redirects-per-client:50}") int maxPerClient) {
    this.clients = clients;
    this.audit = audit;
    this.maxPerClient = Math.max(1, Math.min(maxPerClient, 500));
  }

  @Transactional(readOnly = true)
  public RedirectsView view(String appCode, String clientId) {
    return view(owned(appCode, clientId, false));
  }

  /** Idempotent: adding a URI that is already there changes nothing and is not audited again. */
  public RedirectsView add(String appCode, String clientId, Kind kind, String value) {
    String uri = exact(value);
    Client client = owned(appCode, clientId, true);
    if (client.getSubjectType() == SubjectType.PAIRWISE)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "pairwise_client");
    List<String> current = uris(client, kind);
    if (current.contains(uri)) return view(client);
    if (current.size() >= maxPerClient)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_redirects");
    if (kind == Kind.LOGIN) {
      var entry = new ClientRedirectUri();
      entry.setClient(client);
      entry.setUri(uri);
      client.getRedirectUris().add(entry);
    } else {
      var entry = new ClientPostLogoutRedirectUri();
      entry.setClient(client);
      entry.setUri(uri);
      client.getPostLogoutRedirectUris().add(entry);
    }
    clients.save(client);
    audit.record(action("ADD", kind), "CLIENT", client.getClientId(), appCode, uri);
    return view(client);
  }

  /** Idempotent: removing a URI that is not there gives the same answer. */
  public RedirectsView remove(String appCode, String clientId, Kind kind, String value) {
    String uri = value == null ? "" : value.trim();
    Client client = owned(appCode, clientId, true);
    if (client.getSubjectType() == SubjectType.PAIRWISE)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "pairwise_client");
    if (!uris(client, kind).contains(uri)) return view(client);
    if (kind == Kind.LOGIN) {
      boolean signsPeopleIn =
          client.getAllowedGrantTypes().stream()
              .anyMatch(g -> "authorization_code".equals(g.getGrantType()));
      if (signsPeopleIn && client.getRedirectUris().size() == 1)
        throw new ResponseStatusException(HttpStatus.CONFLICT, "last_redirect");
      client.getRedirectUris().removeIf(r -> uri.equals(r.getUri()));
    } else {
      client.getPostLogoutRedirectUris().removeIf(r -> uri.equals(r.getUri()));
    }
    clients.save(client);
    audit.record(action("REMOVE", kind), "CLIENT", client.getClientId(), appCode, uri);
    return view(client);
  }

  /** The only form accepted from a machine: absolute HTTPS URL with a DNS host, nothing else. */
  static String exact(String value) {
    if (value == null) throw invalid();
    String trimmed = value.trim();
    if (trimmed.isEmpty() || trimmed.length() > 512 || trimmed.chars().anyMatch(c -> c <= 32 || c == 127))
      throw invalid();
    try {
      URI uri = new URI(trimmed);
      if (!"https".equals(uri.getScheme())
          || uri.isOpaque()
          || uri.getRawUserInfo() != null
          || uri.getRawFragment() != null
          || uri.getRawQuery() != null
          || uri.getHost() == null
          || uri.getPort() == 0
          || uri.getPort() > 65535)
        throw invalid();
      if (!dnsHost(uri.getHost())) throw invalid();
      return trimmed;
    } catch (java.net.URISyntaxException | IllegalArgumentException ex) {
      throw invalid();
    }
  }

  /**
   * A DNS host name as the browser sends it: lower case, ASCII (an international name in its
   * {@code xn--} form), at least two labels and never an IP literal. Shared with the entity brands
   * of P2.30, which are chosen by this same host.
   */
  public static boolean dnsHost(String host) {
    if (host == null) return false;
    try {
      return host.equals(host.toLowerCase(Locale.ROOT))
          && host.equals(IDN.toASCII(host))
          && HOST.matcher(host).matches()
          && !host.chars().allMatch(c -> Character.isDigit(c) || c == '.');
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  private Client owned(String appCode, String clientId, boolean forUpdate) {
    if (clientId == null || clientId.isBlank() || clientId.length() > 100) throw notFound();
    var found = forUpdate ? clients.findByClientIdForUpdate(clientId) : clients.findById(clientId);
    return found
        .filter(c -> c.getApp() != null && appCode.equals(c.getApp().getCode()))
        .orElseThrow(MachineClientRedirectService::notFound);
  }

  private static List<String> uris(Client client, Kind kind) {
    return kind == Kind.LOGIN
        ? client.getRedirectUris().stream().map(ClientRedirectUri::getUri).toList()
        : client.getPostLogoutRedirectUris().stream().map(ClientPostLogoutRedirectUri::getUri).toList();
  }

  private static RedirectsView view(Client client) {
    return new RedirectsView(
        client.getClientId(),
        client.getRedirectUris().stream().map(ClientRedirectUri::getUri).sorted().toList(),
        client.getPostLogoutRedirectUris().stream().map(ClientPostLogoutRedirectUri::getUri).sorted().toList());
  }

  private static String action(String verb, Kind kind) {
    return "MACHINE_" + verb + (kind == Kind.LOGIN ? "_REDIRECT_URI" : "_POST_LOGOUT_URI");
  }

  private static ResponseStatusException invalid() {
    return new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_redirect_uri");
  }

  private static ResponseStatusException notFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "client_not_found");
  }
}
