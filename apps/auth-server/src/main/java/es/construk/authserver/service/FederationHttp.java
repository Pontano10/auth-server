package es.construk.authserver.service;

import java.net.URI;
import java.util.Map;

/** The only outbound calls federation makes: discovery and keys (GET) and the token exchange. */
public interface FederationHttp {
  /** GET a JSON object from a public HTTPS address; throws {@link IllegalArgumentException}. */
  Map<String, Object> getJson(URI uri);

  /** POST a form with HTTP Basic client credentials and read a JSON object response. */
  Map<String, Object> postForm(URI uri, Map<String, String> form, String user, String password);
}
