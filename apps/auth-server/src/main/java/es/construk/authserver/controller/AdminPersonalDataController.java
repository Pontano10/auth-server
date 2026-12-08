package es.construk.authserver.controller;

import es.construk.authserver.data.request.PersonalDataRequest;
import es.construk.authserver.data.request.PhotoRequest;
import es.construk.authserver.data.response.PersonalDataResponse;
import es.construk.authserver.data.response.PhotoResponse;
import es.construk.authserver.service.AccountDataService;
import es.construk.authserver.service.PersonalDataService;
import es.construk.authserver.service.PrivilegedStepUp;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Optional personal data, photo, and the GDPR copy and erasure of an account. The owner and a
 * superadmin edit the data (name, job title, phone, language, time zone); only the owner changes
 * the photo. A superadmin may also download the copy and erase an account.
 */
@RestController
@RequestMapping("/admin/user/{userId}")
@RequiredArgsConstructor
public class AdminPersonalDataController {

  private static final String OWNER = "@userIdentityAccess.isOwner(authentication, #userId)";
  private static final String OWNER_OR_ADMIN =
      "hasAuthority('ROLE_GLOBAL_superadmin') or " + OWNER;

  private final PersonalDataService personalData;
  private final AccountDataService accountData;
  private final PrivilegedStepUp stepUp;
  private final es.construk.authserver.service.ErasureTrailService trail;

  @GetMapping("/personal-data")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PersonalDataResponse get(@PathVariable String userId) {
    return personalData.get(userId);
  }

  /** The owner, or a superadmin who keeps the directory up to date (audited like any change). */
  @PutMapping("/personal-data")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PersonalDataResponse update(
      @PathVariable String userId, @RequestBody PersonalDataRequest request) {
    return personalData.update(userId, request);
  }

  @GetMapping("/photo")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PhotoResponse photo(@PathVariable String userId) {
    var photo = personalData.photo(userId);
    return new PhotoResponse(
        photo.contentType(), java.util.Base64.getEncoder().encodeToString(photo.data()));
  }

  /** PNG, JPEG or WebP up to 40 KiB; the portal shrinks the picture before sending it. */
  @PutMapping("/photo")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PersonalDataResponse setPhoto(
      @PathVariable String userId, @RequestBody PhotoRequest request) {
    byte[] data;
    try {
      data = java.util.Base64.getDecoder().decode(request.data() == null ? "" : request.data());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_photo");
    }
    personalData.setPhoto(userId, data);
    return personalData.get(userId);
  }

  @DeleteMapping("/photo")
  @PreAuthorize(OWNER_OR_ADMIN)
  public PersonalDataResponse deletePhoto(@PathVariable String userId) {
    personalData.deletePhoto(userId);
    return personalData.get(userId);
  }

  /** A copy of what the server holds about the person (GDPR access and portability). */
  @GetMapping("/data-export")
  @PreAuthorize(OWNER_OR_ADMIN)
  public Map<String, Object> export(@PathVariable String userId) {
    return accountData.export(userId);
  }

  /**
   * Anonymizes the account; needs a recent sign-in like any privileged change. When the owner asks
   * and a linked app treats it as a request (AR-8, off by default), nothing is erased: the answer
   * says {@code erased: false, requested: true} and names those apps.
   */
  @PostMapping("/erase")
  @PreAuthorize(OWNER_OR_ADMIN)
  public Map<String, Object> erase(@PathVariable String userId) {
    var outcome = stepUp.execute("ERASE_ACCOUNT", () -> accountData.eraseOrRequest(userId));
    if (outcome.erased()) return Map.of("erased", true);
    return Map.of("erased", false, "requested", true, "apps", outcome.requestedApps());
  }

  /** AR-8: what erasing would do and keep, so the person is told before deciding (D-166). */
  @GetMapping("/erasure-preview")
  @PreAuthorize(OWNER_OR_ADMIN)
  public Map<String, Object> erasurePreview(@PathVariable String userId) {
    return trail.preview(userId);
  }
}
