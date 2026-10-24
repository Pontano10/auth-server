package es.construk.auth.rs;

import java.util.List;

/** Explicit Jackson creator and immutable cached authorities. */
public record SecurityRuleDto(String pathPattern, String httpMethod, List<String> authorities) {
  public SecurityRuleDto {
    authorities =
        authorities == null
            ? List.of()
            : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(authorities));
  }
}
