package es.construk.authserver.service;

import es.construk.authserver.data.request.PersonalDataRequest;
import es.construk.authserver.data.response.PersonalDataResponse;
import es.construk.authserver.jpa.entity.UserPhoto;
import es.construk.authserver.jpa.entity.UserProfile;
import es.construk.authserver.jpa.repository.UserPhotoRepository;
import es.construk.authserver.jpa.repository.UserProfileRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Arrays;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Optional personal data (name, phone, job title, language, time zone and photo). Nothing here is
 * required to use the account; the owner edits it and can remove it at any time.
 */
@Service
@RequiredArgsConstructor
public class PersonalDataService {
  public static final int MAX_PHOTO_BYTES = 40 * 1024; // base64 plus JSON must fit the 64 KiB of the API proxy
  private static final Pattern PHONE = Pattern.compile("^\\+?[0-9 ()\\-]{6,32}$");
  private static final Pattern LOCALE = Pattern.compile("^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$");

  public record Photo(String contentType, byte[] data) {
    public Photo {
      data = data == null ? null : data.clone();
    }

    @Override
    public byte[] data() {
      return data == null ? null : data.clone();
    }
  }

  private final UserRepository users;
  private final UserProfileRepository profiles;
  private final UserPhotoRepository photos;
  private final AuditLogService audit;

  @Transactional(readOnly = true)
  public PersonalDataResponse get(String userId) {
    requireUser(userId);
    var profile = profiles.findById(userId).orElse(null);
    boolean hasPhoto = photos.existsById(userId);
    if (profile == null) return new PersonalDataResponse(null, null, null, null, null, hasPhoto, null);
    return new PersonalDataResponse(
        profile.getDisplayName(),
        profile.getPhone(),
        profile.getJobTitle(),
        profile.getLocale(),
        profile.getTimeZone(),
        hasPhoto,
        profile.getUpdatedAt());
  }

  @Transactional
  public PersonalDataResponse update(String userId, PersonalDataRequest request) {
    return update(userId, request, false);
  }

  /**
   * Con {@code keepPhone} el teléfono guardado no se toca y se ignora el de la petición (API de
   * cuenta sin scope {@code phone}, P2.28). {@code UserProfile} solo escribe las columnas que
   * cambian, así que un teléfono cambiado a la vez desde el portal no se pisa con el leído aquí.
   */
  @Transactional
  public PersonalDataResponse update(String userId, PersonalDataRequest request, boolean keepPhone) {
    requireUser(userId);
    var profile = profiles.findById(userId).orElseGet(() -> new UserProfile(userId));
    profile.setDisplayName(text(request.displayName(), 100, "name"));
    profile.setJobTitle(text(request.jobTitle(), 100, "job_title"));
    if (!keepPhone) {
      String phone = text(request.phone(), 32, "phone");
      if (phone != null && !PHONE.matcher(phone).matches()) throw bad("phone");
      profile.setPhone(phone);
    }
    String locale = text(request.locale(), 16, "locale");
    if (locale != null && !LOCALE.matcher(locale).matches()) throw bad("locale");
    profile.setLocale(locale);
    String zone = text(request.timeZone(), 64, "time_zone");
    if (zone != null && !ZoneId.getAvailableZoneIds().contains(zone)) throw bad("time_zone");
    profile.setTimeZone(zone);
    profile.setUpdatedAt(Instant.now());
    profiles.save(profile);
    audit.record("UPDATE_PERSONAL_DATA", "USER", userId, null, null);
    return get(userId);
  }

  @Transactional(readOnly = true)
  public Photo photo(String userId) {
    return photos
        .findById(userId)
        .map(p -> new Photo(p.getContentType(), p.getData()))
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Sin foto"));
  }

  @Transactional
  public void setPhoto(String userId, byte[] data) {
    requireUser(userId);
    if (data == null || data.length == 0) throw bad("photo");
    if (data.length > MAX_PHOTO_BYTES)
      throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "photo_too_large");
    String type = detectType(data);
    if (type == null) throw new ResponseStatusException(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "photo_type");
    // ASVS 5.2.6 and 14.2.8: no oversized pictures, no location or camera metadata.
    try {
      data = es.construk.authserver.security.ImageSafety.sanitize(type.substring(6), data);
    } catch (es.construk.authserver.security.ImageSafety.UnsafeImageException ex) {
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "photo_image");
    }
    var photo = photos.findById(userId).orElseGet(() -> new UserPhoto(userId));
    photo.setContentType(type);
    photo.setData(data);
    photo.setUpdatedAt(Instant.now());
    photos.save(photo);
    audit.record("UPDATE_PHOTO", "USER", userId, null, null);
  }

  @Transactional
  public void deletePhoto(String userId) {
    requireUser(userId);
    if (photos.existsById(userId)) {
      photos.deleteById(userId);
      audit.record("DELETE_PHOTO", "USER", userId, null, null);
    }
  }

  /** The type comes from the bytes, never from what the client says it sent. */
  static String detectType(byte[] d) {
    if (d.length > 8
        && Arrays.equals(Arrays.copyOf(d, 8), new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}))
      return "image/png";
    if (d.length > 3 && d[0] == (byte) 0xFF && d[1] == (byte) 0xD8 && d[2] == (byte) 0xFF)
      return "image/jpeg";
    if (d.length > 12
        && d[0] == 'R' && d[1] == 'I' && d[2] == 'F' && d[3] == 'F'
        && d[8] == 'W' && d[9] == 'E' && d[10] == 'B' && d[11] == 'P')
      return "image/webp";
    return null;
  }

  private void requireUser(String userId) {
    if (!users.existsById(userId))
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado");
  }

  private static String text(String value, int max, String field) {
    if (value == null) return null;
    String trimmed = value.strip();
    if (trimmed.isEmpty()) return null;
    if (trimmed.length() > max || trimmed.chars().anyMatch(Character::isISOControl)) throw bad(field);
    return trimmed;
  }

  private static ResponseStatusException bad(String field) {
    return new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_" + field);
  }
}
