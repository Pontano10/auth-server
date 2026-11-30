package es.construk.auth.rs;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Result of bearer validation: who presented the token and for which client and audience. It
 * carries no permissions; authorities come from endpoint policies and ownership from the
 * application.
 *
 * @param subject {@code sub}, or {@code null} for client-credentials tokens
 * @param clientId client the token was issued to
 * @param audiences {@code aud} values; always contains the configured audience
 * @param scopes granted scopes
 * @param expiresAt {@code exp}
 * @param claims remaining claims, read-only
 */
public record VerifiedBearer(
    String subject,
    String clientId,
    List<String> audiences,
    Set<String> scopes,
    Instant expiresAt,
    Map<String, Object> claims) {

  /** Claim with the person's groups (multigroup, P2.22). */
  public static final String GROUPS_CLAIM = "urn:construk:auth:groups:v1";

  /** One group of the person, with only this application's attributes. */
  public record Group(String slug, String name, Map<String, Object> attributes) {
    public Group {
      attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }
  }

  public VerifiedBearer {
    audiences = audiences == null ? List.of() : List.copyOf(audiences);
    scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
    claims = claims == null ? Map.of() : Map.copyOf(claims);
  }

  /**
   * The active group ({@code group:<slug>} in the scope), chosen at sign-in or on renewal and
   * checked by Auth Server when the token was issued. Empty without one, or if the scope were to
   * carry more than one (Auth Server never issues that).
   */
  public java.util.Optional<String> activeGroup() {
    List<String> found =
        scopes.stream()
            .filter(s -> s.startsWith("group:") && s.length() > "group:".length())
            .map(s -> s.substring("group:".length()))
            .toList();
    return found.size() == 1 ? java.util.Optional.of(found.getFirst()) : java.util.Optional.empty();
  }

  /** The groups in {@link #GROUPS_CLAIM}; entries without a slug are skipped. */
  public List<Group> groups() {
    if (!(claims.get(GROUPS_CLAIM) instanceof java.util.Collection<?> entries)) return List.of();
    var out = new java.util.ArrayList<Group>();
    for (Object entry : entries) {
      if (!(entry instanceof Map<?, ?> map) || !(map.get("slug") instanceof String slug)) continue;
      var attributes = new java.util.LinkedHashMap<String, Object>();
      if (map.get("attributes") instanceof Map<?, ?> values)
        values.forEach((k, v) -> { if (k instanceof String key && v != null) attributes.put(key, v); });
      out.add(new Group(slug, map.get("name") instanceof String n ? n : slug, attributes));
    }
    return List.copyOf(out);
  }

  /**
   * The active group's entry, e.g. to pick the data pool from {@code attributes().get("pool")}.
   * Choose the pool from this validated token, never from a parameter sent by the browser.
   */
  public java.util.Optional<Group> activeGroupDetails() {
    return activeGroup().flatMap(slug -> groups().stream().filter(g -> g.slug().equals(slug)).findFirst());
  }
}
