package es.construk.authserver.controller;

import es.construk.authserver.service.TotpService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
public class TotpController {
  private static final String OWNER = "@userIdentityAccess.isOwner(authentication, #userId)";
  private final TotpService totp;

  public record Confirmation(@NotBlank @Size(max = 16) String code) {}

  @GetMapping("/user/{userId}/totp")
  @PreAuthorize(OWNER)
  public TotpService.Status status(@PathVariable String userId) {
    return totp.status(userId);
  }

  @PostMapping(path = "/user/{userId}/totp/enroll", consumes = "application/json")
  @PreAuthorize(OWNER)
  public TotpService.Enrollment enroll(@PathVariable String userId) {
    return totp.begin(userId);
  }

  @PostMapping(path = "/user/{userId}/totp/confirm", consumes = "application/json")
  @PreAuthorize(OWNER)
  public TotpService.Status confirm(
      @PathVariable String userId, @Valid @RequestBody Confirmation body) {
    if (!totp.confirm(userId, body.code().strip()))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Código no válido");
    return totp.status(userId);
  }

  @DeleteMapping("/user/{userId}/totp")
  @PreAuthorize(OWNER)
  public TotpService.Status disable(@PathVariable String userId) {
    totp.disable(userId);
    return totp.status(userId);
  }
}
