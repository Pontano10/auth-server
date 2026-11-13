package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AttributeDef;
import java.math.BigDecimal;
import java.util.Locale;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Validation of an attribute value against its declared type (users and groups share it). */
final class AttributeValues {
  private static final int MAX_NORMALIZED_NUMBER_LENGTH = 256;

  private AttributeValues() {}

  static String validate(AttributeDef.Type type, String value) {
    if (value.length() > 256 || value.chars().anyMatch(Character::isISOControl)) throw bad();
    switch (type) {
      case NUMBER -> {
        if (value.length() > 32) throw bad();
        try {
          BigDecimal normalized = new BigDecimal(value).stripTrailingZeros();
          long precision = normalized.precision();
          long scale = normalized.scale();
          long outputLength =
              scale <= 0
                  ? precision - scale
                  : scale >= precision ? scale + 2 : precision + 1;
          if (normalized.signum() < 0) outputLength++;
          if (outputLength > MAX_NORMALIZED_NUMBER_LENGTH) throw bad();
          return normalized.toPlainString();
        } catch (NumberFormatException | ArithmeticException e) {
          throw bad();
        }
      }
      case BOOLEAN -> {
        String lower = value.toLowerCase(Locale.ROOT);
        if (!lower.equals("true") && !lower.equals("false")) throw bad();
        return lower;
      }
      default -> {
        return value;
      }
    }
  }

  private static ResponseStatusException bad() {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_value");
  }
}
