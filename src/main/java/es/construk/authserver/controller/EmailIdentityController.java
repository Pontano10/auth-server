package es.construk.authserver.controller;

import es.construk.authserver.data.response.SessionRevocationResponse;
import es.construk.authserver.service.EmailIdentityService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin/user/{userId}")
@PreAuthorize("#userId == authentication.principal.attributes['sub']")
@RequiredArgsConstructor
public class EmailIdentityController {
  private final EmailIdentityService emails;

  public record Confirmation(
      @NotBlank @Size(max = 64) String challengeId, @NotBlank @Size(max = 128) String code) {}

  public record Address(@NotNull @Size(max = 254) String email) {}

  @GetMapping("/email-verification")
  public EmailIdentityService.Status status(@PathVariable String userId) {
    return emails.status(userId);
  }

  @PostMapping("/email-verification/request")
  public EmailIdentityService.Status request(@PathVariable String userId) {
    return emails.request(userId);
  }

  @PostMapping("/email-verification/confirm")
  public ResponseEntity<Void> confirm(
      @PathVariable String userId, @Valid @RequestBody Confirmation body) {
    return emails.confirm(userId, body.challengeId(), body.code())
        ? ResponseEntity.noContent().build()
        : ResponseEntity.badRequest().build();
  }

  @PutMapping("/email")
  public SessionRevocationResponse change(
      @PathVariable String userId, @Valid @RequestBody Address body) {
    return new SessionRevocationResponse(emails.change(userId, body.email()));
  }
}
