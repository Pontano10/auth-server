package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.AttributeDef;
import es.construk.authserver.jpa.entity.UserAttribute;
import es.construk.authserver.jpa.repository.AppRepository;
import es.construk.authserver.jpa.repository.AttributeDefRepository;
import es.construk.authserver.jpa.repository.UserAttributeRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Custom attributes: an app defines them, its administrators set the values, and tokens carry them
 * only for clients that ask for the {@code attributes} scope. Users never edit them: an app trusts
 * these values.
 */
@Service
@RequiredArgsConstructor
public class AdminAttributeService {
  public static final int MAX_PER_APP = 20;
  private static final Pattern KEY = Pattern.compile("^[a-z][a-z0-9_]{0,39}$");

  public record Definition(Long id, String appCode, String key, String label, String type) {}

  public record Value(Long defId, String appCode, String key, String label, String type, String value) {}

  private final AttributeDefRepository defs;
  private final UserAttributeRepository values;
  private final es.construk.authserver.jpa.repository.GroupAttributeRepository groupValues;
  private final AppRepository apps;
  private final UserRepository users;
  private final AppManagementAccessService access;
  private final AuditLogService audit;

  @Transactional(readOnly = true)
  public List<Definition> definitions(String appCode) {
    access.requireCanManageApp(appCode);
    findApp(appCode);
    return defs.findByApp_CodeOrderByKey(appCode).stream().map(AdminAttributeService::toDefinition).toList();
  }

  @Transactional
  public Definition create(String appCode, String key, String label, String type) {
    access.requireCanManageApp(appCode);
    var app = findApp(appCode);
    String cleanKey = key == null ? "" : key.strip();
    if (!KEY.matcher(cleanKey).matches()) throw bad("invalid_key");
    String cleanLabel = label(label);
    var parsedType = type(type);
    if (defs.existsByApp_CodeAndKey(appCode, cleanKey))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "attribute_exists");
    if (defs.countByApp_Code(appCode) >= MAX_PER_APP)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "too_many_attributes");
    var def = new AttributeDef();
    def.setApp(app);
    def.setKey(cleanKey);
    def.setLabel(cleanLabel);
    def.setType(parsedType);
    var saved = defs.save(def);
    audit.record("CREATE_ATTRIBUTE", "ATTRIBUTE", cleanKey, appCode, null);
    return toDefinition(saved);
  }

  /** Only the label changes: renaming the key or the type would break apps reading the claim. */
  @Transactional
  public Definition rename(String appCode, Long id, String label) {
    access.requireCanManageApp(appCode);
    var def = find(appCode, id);
    def.setLabel(label(label));
    audit.record("UPDATE_ATTRIBUTE", "ATTRIBUTE", def.getKey(), appCode, null);
    return toDefinition(defs.save(def));
  }

  @Transactional
  public void delete(String appCode, Long id) {
    access.requireCanManageApp(appCode);
    var def = find(appCode, id);
    values.deleteByDefId(id);
    groupValues.deleteByDefId(id);
    defs.delete(def);
    audit.record("DELETE_ATTRIBUTE", "ATTRIBUTE", def.getKey(), appCode, null);
  }

  /** Every attribute the caller may manage, with the user's current value or null. */
  @Transactional(readOnly = true)
  public List<Value> forUser(String userId) {
    requireUser(userId);
    var current = values.findAllForUser(userId);
    var result = new ArrayList<Value>();
    for (var def : defs.findAll()) {
      String code = def.getApp().getCode();
      if (!canManage(code)) continue;
      String value =
          current.stream()
              .filter(v -> v.getDef().getId().equals(def.getId()))
              .map(UserAttribute::getValue)
              .findFirst()
              .orElse(null);
      result.add(toValue(def, value));
    }
    result.sort(
        java.util.Comparator.comparing(Value::appCode).thenComparing(Value::key));
    return result;
  }

  @Transactional
  public Value set(String userId, Long defId, String raw) {
    requireUser(userId);
    var def = defs.findById(defId).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "attribute_not_found"));
    String code = def.getApp().getCode();
    access.requireCanManageApp(code);
    String value = raw == null ? "" : raw.strip();
    var existing = values.findByUserIdAndDef_Id(userId, defId);
    if (value.isEmpty()) {
      existing.ifPresent(values::delete);
      audit.record("CLEAR_USER_ATTRIBUTE", "USER", userId, code, def.getKey());
      return toValue(def, null);
    }
    value = validate(def.getType(), value);
    var attribute = existing.orElseGet(UserAttribute::new);
    attribute.setUserId(userId);
    attribute.setDef(def);
    attribute.setValue(value);
    attribute.setUpdatedAt(Instant.now());
    values.save(attribute);
    // The value itself stays out of the audit log: it is personal data.
    audit.record("SET_USER_ATTRIBUTE", "USER", userId, code, def.getKey());
    return toValue(def, value);
  }

  private static String validate(AttributeDef.Type type, String value) {
    if (value.length() > 256 || value.chars().anyMatch(Character::isISOControl)) throw bad("value");
    switch (type) {
      case NUMBER -> {
        if (value.length() > 32) throw bad("value");
        try {
          return new BigDecimal(value).stripTrailingZeros().toPlainString();
        } catch (NumberFormatException e) {
          throw bad("value");
        }
      }
      case BOOLEAN -> {
        String lower = value.toLowerCase(Locale.ROOT);
        if (!lower.equals("true") && !lower.equals("false")) throw bad("value");
        return lower;
      }
      default -> {
        return value;
      }
    }
  }

  private boolean canManage(String appCode) {
    try {
      access.requireCanManageApp(appCode);
      return true;
    } catch (ResponseStatusException e) {
      return false;
    }
  }

  private AttributeDef find(String appCode, Long id) {
    return defs.findByIdAndApp_Code(id, appCode)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "attribute_not_found"));
  }

  private es.construk.authserver.jpa.entity.App findApp(String code) {
    return apps.findByCode(code)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "App no encontrada"));
  }

  private void requireUser(String userId) {
    if (!users.existsById(userId))
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado");
  }

  private static String label(String label) {
    String clean = label == null ? "" : label.strip();
    if (clean.isEmpty() || clean.length() > 80 || clean.chars().anyMatch(Character::isISOControl))
      throw bad("label");
    return clean;
  }

  private static AttributeDef.Type type(String type) {
    try {
      return AttributeDef.Type.valueOf(type == null ? "" : type.strip().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException e) {
      throw bad("type");
    }
  }

  private static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_" + field);
  }

  private static Definition toDefinition(AttributeDef d) {
    return new Definition(d.getId(), d.getApp().getCode(), d.getKey(), d.getLabel(), d.getType().name());
  }

  private static Value toValue(AttributeDef d, String value) {
    return new Value(d.getId(), d.getApp().getCode(), d.getKey(), d.getLabel(), d.getType().name(), value);
  }
}
