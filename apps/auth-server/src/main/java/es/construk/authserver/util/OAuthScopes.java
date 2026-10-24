package es.construk.authserver.util;

import es.construk.authserver.exception.OAuthJsonException;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/** RFC 6749 scope-token grammar, shared by grants, consent and resource-server claims. */
public final class OAuthScopes {
  private static final Pattern SYNTAX =
      Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+( [\\x21\\x23-\\x5B\\x5D-\\x7E]+)*");
  private static final int MAX_LENGTH = 512;

  private OAuthScopes() {}

  public static boolean isValid(String value) {
    return value != null && value.length() <= MAX_LENGTH && SYNTAX.matcher(value).matches();
  }

  public static Set<String> parse(String value) {
    if (!isValid(value)) throw new OAuthJsonException("invalid_scope");
    return Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(value.split(" "))));
  }

  public static String canonical(String value) {
    return String.join(" ", parse(value));
  }
}
