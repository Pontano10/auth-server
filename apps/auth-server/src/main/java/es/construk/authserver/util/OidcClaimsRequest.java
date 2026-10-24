package es.construk.authserver.util;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.json.JsonMapper;

/** Strict, minimized profile for the OIDC {@code claims} authorization parameter. */
public final class OidcClaimsRequest {
  public static final int MAX_JSON_BYTES = 2048;
  public static final int MAX_CLAIMS_PER_DESTINATION = 4;
  public static final int MAX_VALUES_PER_CLAIM = 8;
  public static final List<String> SUPPORTED_CLAIMS =
      List.of("email", "email_verified", "name", "preferred_username");

  private static final Set<String> SUPPORTED = Set.copyOf(SUPPORTED_CLAIMS);
  private static final JsonMapper JSON =
      JsonMapper.builder()
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
          .build();

  private OidcClaimsRequest() {}

  /** Parses the supported destinations, essentialness and value qualifiers. */
  public static Request parse(String json) {
    if (json == null) return Request.none();
    if (json.isBlank() || json.getBytes(StandardCharsets.UTF_8).length > MAX_JSON_BYTES)
      throw invalid();
    try {
      JsonNode root = JSON.readTree(json);
      if (!(root instanceof ObjectNode object)) throw invalid();
      Set<String> idToken = new LinkedHashSet<>();
      Set<String> userInfo = new LinkedHashSet<>();
      Set<String> essentialIdToken = new LinkedHashSet<>();
      Set<String> essentialUserInfo = new LinkedHashSet<>();
      Map<String, ClaimQualifier> idTokenQualifiers = new LinkedHashMap<>();
      Map<String, ClaimQualifier> userInfoQualifiers = new LinkedHashMap<>();
      var fields = object.properties().iterator();
      while (fields.hasNext()) {
        var field = fields.next();
        Set<String> destination;
        Set<String> essentialDestination;
        Map<String, ClaimQualifier> qualifiers;
        switch (field.getKey()) {
          case "id_token" -> {
            destination = idToken;
            essentialDestination = essentialIdToken;
            qualifiers = idTokenQualifiers;
          }
          case "userinfo" -> {
            destination = userInfo;
            essentialDestination = essentialUserInfo;
            qualifiers = userInfoQualifiers;
          }
          default -> {
            continue; // OIDC Core says unrecognized top-level members are ignored.
          }
        }
        if (!(field.getValue() instanceof ObjectNode requested)
            || requested.size() > MAX_CLAIMS_PER_DESTINATION) throw invalid();
        var claimFields = requested.properties().iterator();
        while (claimFields.hasNext()) {
          var claim = claimFields.next();
          boolean subjectClaim = "sub".equals(claim.getKey());
          if (!SUPPORTED.contains(claim.getKey()) && !subjectClaim)
            continue; // Unsupported optional claims are not returned.
          ParsedClaim parsed = parseClaim(claim.getKey(), claim.getValue());
          if (subjectClaim) {
            if (parsed.qualifier().hasValueConstraint())
              qualifiers.put("sub", parsed.qualifier());
            continue; // The default subject claim is emitted separately and cannot be replaced.
          }
          destination.add(claim.getKey());
          if (parsed.essential()) essentialDestination.add(claim.getKey());
          if (parsed.qualifier().hasValueConstraint())
            qualifiers.put(claim.getKey(), parsed.qualifier());
        }
      }
      return new Request(
          idToken,
          userInfo,
          essentialIdToken,
          essentialUserInfo,
          idTokenQualifiers,
          userInfoQualifiers);
    } catch (JacksonException exception) {
      throw invalid();
    }
  }

  private static ParsedClaim parseClaim(String claim, JsonNode requirement) {
    if (requirement == null || requirement.isNull())
      return new ParsedClaim(false, ClaimQualifier.none());
    if (!(requirement instanceof ObjectNode object)) throw invalid();

    boolean essential = false;
    if (object.has("essential")) {
      JsonNode value = object.get("essential");
      if (!value.isBoolean()) throw invalid();
      essential = value.booleanValue();
    }

    boolean hasValue = object.has("value");
    boolean hasValues = object.has("values");
    if (hasValue && hasValues) throw invalid();
    if (hasValue) {
      JsonNode value = object.get("value");
      if (!validValue(claim, value)) throw invalid();
      return new ParsedClaim(essential, new ClaimQualifier(value.deepCopy(), List.of()));
    }
    if (hasValues) {
      JsonNode valuesNode = object.get("values");
      if (!(valuesNode instanceof ArrayNode values)
          || values.isEmpty()
          || values.size() > MAX_VALUES_PER_CLAIM) throw invalid();
      var accepted = new ArrayList<JsonNode>(values.size());
      for (JsonNode value : values) {
        if (!validValue(claim, value)) throw invalid();
        accepted.add(value.deepCopy());
      }
      return new ParsedClaim(essential, new ClaimQualifier(null, accepted));
    }
    // Unknown qualifier members are ignored as required by OIDC Core.
    return new ParsedClaim(essential, ClaimQualifier.none());
  }

  private static boolean validValue(String claim, JsonNode value) {
    return "email_verified".equals(claim) ? value.isBoolean() : value.isTextual();
  }

  /** Checks a request against the client's explicit optional-claim allowlist and scope syntax. */
  public static Request validate(String json, Collection<String> allowedClaims, String scopes) {
    Request request = parse(json);
    Set<String> allowed = validateAllowedClaims(allowedClaims);
    if (!allowed.containsAll(request.all())) throw invalid();
    if (!OAuthScopes.isValid(scopes)) throw new RequestException("invalid_scope");
    return request;
  }

  /** Normalizes admin-controlled client claim allowlists to the fixed supported catalogue. */
  public static Set<String> validateAllowedClaims(Collection<String> claims) {
    if (claims == null || claims.isEmpty()) return Set.of();
    if (claims.size() > SUPPORTED_CLAIMS.size()) throw invalid();
    var normalized = new LinkedHashSet<String>();
    for (String claim : claims) {
      if (claim == null || !SUPPORTED.contains(claim) || !normalized.add(claim)) throw invalid();
    }
    return Collections.unmodifiableSet(normalized);
  }

  private static RequestException invalid() {
    return new RequestException("invalid_request");
  }

  private record ParsedClaim(boolean essential, ClaimQualifier qualifier) {}

  private record ClaimQualifier(JsonNode value, List<JsonNode> values) {
    ClaimQualifier {
      values = List.copyOf(values);
    }

    static ClaimQualifier none() {
      return new ClaimQualifier(null, List.of());
    }

    boolean hasValueConstraint() {
      return value != null || !values.isEmpty();
    }

    boolean matches(Object actual) {
      if (value != null) return matches(value, actual);
      if (!values.isEmpty()) return values.stream().anyMatch(candidate -> matches(candidate, actual));
      return true;
    }

    void appendTo(ObjectNode target) {
      if (value != null) target.set("value", value.deepCopy());
      if (!values.isEmpty()) {
        ArrayNode array = target.putArray("values");
        values.forEach(element -> array.add(element.deepCopy()));
      }
    }

    private static boolean matches(JsonNode expected, Object actual) {
      if (expected.isTextual()) return actual instanceof String text && text.equals(expected.asString());
      if (expected.isBoolean()) return actual instanceof Boolean bool && bool == expected.booleanValue();
      return false;
    }
  }

  public record Request(
      Set<String> idToken,
      Set<String> userInfo,
      Set<String> essentialIdToken,
      Set<String> essentialUserInfo,
      Map<String, ClaimQualifier> idTokenQualifiers,
      Map<String, ClaimQualifier> userInfoQualifiers) {
    public Request {
      idToken = immutableSet(idToken);
      userInfo = immutableSet(userInfo);
      essentialIdToken = immutableSet(essentialIdToken);
      essentialUserInfo = immutableSet(essentialUserInfo);
      idTokenQualifiers = immutableMap(idTokenQualifiers);
      userInfoQualifiers = immutableMap(userInfoQualifiers);
    }

    public Request(
        Set<String> idToken,
        Set<String> userInfo,
        Set<String> essentialIdToken,
        Set<String> essentialUserInfo) {
      this(
          idToken,
          userInfo,
          essentialIdToken,
          essentialUserInfo,
          Map.of(),
          Map.of());
    }

    private static Set<String> immutableSet(Set<String> values) {
      return Collections.unmodifiableSet(new LinkedHashSet<>(values));
    }

    private static Map<String, ClaimQualifier> immutableMap(Map<String, ClaimQualifier> values) {
      return Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    public static Request none() {
      return new Request(Set.of(), Set.of(), Set.of(), Set.of(), Map.of(), Map.of());
    }

    public boolean isEmpty() {
      return idToken.isEmpty()
          && userInfo.isEmpty()
          && !idTokenQualifiers.containsKey("sub")
          && !userInfoQualifiers.containsKey("sub");
    }

    public Set<String> all() {
      var all = new LinkedHashSet<>(idToken);
      all.addAll(userInfo);
      return Collections.unmodifiableSet(all);
    }

    public boolean contains(Request requested) {
      return idToken.containsAll(requested.idToken)
          && userInfo.containsAll(requested.userInfo)
          && essentialIdToken.containsAll(requested.essentialIdToken)
          && essentialUserInfo.containsAll(requested.essentialUserInfo);
    }

    public boolean subjectMatches(String subject) {
      ClaimQualifier idTokenSubject = idTokenQualifiers.get("sub");
      ClaimQualifier userInfoSubject = userInfoQualifiers.get("sub");
      return (idTokenSubject == null || idTokenSubject.matches(subject))
          && (userInfoSubject == null || userInfoSubject.matches(subject));
    }

    /** Consent covers claim names/destinations; value constraints remain per-request hints. */
    public Request union(Request other) {
      var id = new LinkedHashSet<>(idToken);
      id.addAll(other.idToken);
      var info = new LinkedHashSet<>(userInfo);
      info.addAll(other.userInfo);
      var essentialId = new LinkedHashSet<>(essentialIdToken);
      essentialId.addAll(other.essentialIdToken);
      var essentialInfo = new LinkedHashSet<>(essentialUserInfo);
      essentialInfo.addAll(other.essentialUserInfo);
      return new Request(id, info, essentialId, essentialInfo);
    }

    public Request restrictTo(Collection<String> allowedClaims) {
      Set<String> allowed = validateAllowedClaims(allowedClaims);
      var id = new LinkedHashSet<>(idToken);
      id.retainAll(allowed);
      var info = new LinkedHashSet<>(userInfo);
      info.retainAll(allowed);
      var essentialId = new LinkedHashSet<>(essentialIdToken);
      essentialId.retainAll(id);
      var essentialInfo = new LinkedHashSet<>(essentialUserInfo);
      essentialInfo.retainAll(info);
      var idQualifiers = new LinkedHashMap<>(idTokenQualifiers);
      idQualifiers.keySet().retainAll(id);
      if (idTokenQualifiers.containsKey("sub"))
        idQualifiers.put("sub", idTokenQualifiers.get("sub"));
      var infoQualifiers = new LinkedHashMap<>(userInfoQualifiers);
      infoQualifiers.keySet().retainAll(info);
      if (userInfoQualifiers.containsKey("sub"))
        infoQualifiers.put("sub", userInfoQualifiers.get("sub"));
      return new Request(id, info, essentialId, essentialInfo, idQualifiers, infoQualifiers);
    }

    public Map<String, Object> select(String destination, Map<String, Object> available) {
      Set<String> claims;
      Map<String, ClaimQualifier> qualifiers;
      switch (destination) {
        case "id_token" -> {
          claims = idToken;
          qualifiers = idTokenQualifiers;
        }
        case "userinfo" -> {
          claims = userInfo;
          qualifiers = userInfoQualifiers;
        }
        default -> throw new IllegalArgumentException("Unknown OIDC claim destination");
      }
      var selected = new LinkedHashMap<String, Object>();
      for (String claim : claims) {
        if (!available.containsKey(claim)) continue;
        Object value = available.get(claim);
        ClaimQualifier qualifier = qualifiers.get(claim);
        if (qualifier == null || qualifier.matches(value)) selected.put(claim, value);
      }
      return Collections.unmodifiableMap(selected);
    }

    /** Canonical storage retains destination, essentialness and value-match qualifiers. */
    public String canonicalJson() {
      if (isEmpty()) return null;
      ObjectNode root = JSON.createObjectNode();
      addDestination(root, "id_token", idToken, essentialIdToken, idTokenQualifiers);
      addDestination(root, "userinfo", userInfo, essentialUserInfo, userInfoQualifiers);
      return root.toString();
    }

    private static void addDestination(
        ObjectNode root,
        String name,
        Set<String> claims,
        Set<String> essential,
        Map<String, ClaimQualifier> qualifiers) {
      var names = new LinkedHashSet<>(claims);
      if (qualifiers.containsKey("sub")) names.add("sub");
      if (names.isEmpty()) return;
      ObjectNode destination = root.putObject(name);
      List<String> sorted = new ArrayList<>(names);
      Collections.sort(sorted);
      for (String claim : sorted) {
        ClaimQualifier qualifier = qualifiers.get(claim);
        if (!essential.contains(claim) && qualifier == null) {
          destination.putNull(claim);
          continue;
        }
        ObjectNode requirement = destination.putObject(claim);
        if (essential.contains(claim)) requirement.put("essential", true);
        if (qualifier != null) qualifier.appendTo(requirement);
      }
    }
  }

  public static final class RequestException extends IllegalArgumentException {
    private final String oauthError;

    private RequestException(String oauthError) {
      super("Invalid OIDC claims request");
      this.oauthError = oauthError;
    }

    public String oauthError() {
      return oauthError;
    }
  }
}
