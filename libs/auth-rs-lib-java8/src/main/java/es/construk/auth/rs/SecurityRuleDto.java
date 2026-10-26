package es.construk.auth.rs;

import java.util.List;

/** Explicit Jackson creator and immutable cached authorities. */
@lombok.Value
@lombok.experimental.Accessors(fluent = true)
public class SecurityRuleDto {
  private final String pathPattern;
  private final String httpMethod;
  private final List<String> authorities;

  @com.fasterxml.jackson.annotation.JsonCreator
  public SecurityRuleDto(
      @com.fasterxml.jackson.annotation.JsonProperty("pathPattern") String pathPattern,
      @com.fasterxml.jackson.annotation.JsonProperty("httpMethod") String httpMethod,
      @com.fasterxml.jackson.annotation.JsonProperty("authorities") List<String> authorities) {
    authorities =
        authorities == null
            ? Compat.list()
            : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(authorities));
    this.pathPattern = pathPattern;
    this.httpMethod = httpMethod;
    this.authorities = authorities;
  }
}
