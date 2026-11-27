package es.construk.authserver.security;

import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Shared login identifier rules. A person's full name belongs to their optional profile. */
public final class UsernamePolicy {
  public static final String REGEX = "[A-Za-z0-9._-]{3,64}";
  private static final Pattern PATTERN = Pattern.compile(REGEX);

  private UsernamePolicy() {}

  public static boolean valid(String value) {
    return value != null && PATTERN.matcher(value).matches();
  }

  public static String require(String value) {
    String name = value == null ? "" : value.strip();
    if (!valid(name)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
        "El nombre de usuario debe tener entre 3 y 64 caracteres: letras sin tildes, números, punto, guion y guion bajo");
    return name;
  }
}
