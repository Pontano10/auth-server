package es.construk.authserver.controller;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.exception.OAuthJsonException;
import es.construk.authserver.exception.OAuthRedirectException;
import es.construk.authserver.util.OAuthUris;
import es.construk.authserver.web.AuthenticationRateLimitFilter.ClientRateLimitExceededException;
import java.net.URI;
import java.util.Map;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestControllerAdvice
@lombok.RequiredArgsConstructor
public class OAuthExceptionHandler {
  private final es.construk.authserver.web.AuthorizationErrors authorizationErrors;

  @ExceptionHandler(
      es.construk.authserver.exception.IdentityReauthenticationRequiredException.class)
  public ResponseEntity<Map<String, Object>> identityReauthenticationRequired() {
    return ResponseEntity.status(HttpStatus.FORBIDDEN)
        .body(Map.of("error", "reauthentication_required"));
  }

  @ExceptionHandler({
    org.springframework.web.bind.MissingServletRequestParameterException.class,
    org.springframework.web.method.annotation.MethodArgumentTypeMismatchException.class,
    org.springframework.web.bind.MethodArgumentNotValidException.class,
    org.springframework.http.converter.HttpMessageNotReadableException.class
  })
  public ResponseEntity<?> malformedRequest(
      Exception error, jakarta.servlet.http.HttpServletRequest request) {
    return authorizationErrors.response(request, "invalid_request");
  }

  @ExceptionHandler(IllegalArgumentException.class)
  public ResponseEntity<?> handleInvalidInput(
      IllegalArgumentException e, jakarta.servlet.http.HttpServletRequest request) {
    return authorizationErrors.response(request, "invalid_request");
  }

  @ExceptionHandler(es.construk.authserver.exception.UnknownClientException.class)
  public ResponseEntity<?> unknownClient(
      es.construk.authserver.exception.UnknownClientException error,
      jakarta.servlet.http.HttpServletRequest request) {
    return authorizationErrors.response(request, "invalid_request");
  }

  @ExceptionHandler(org.springframework.dao.DataIntegrityViolationException.class)
  public ResponseEntity<Map<String, Object>> handleConflict(
      org.springframework.dao.DataIntegrityViolationException e) {
    return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "data_conflict"));
  }

  @ExceptionHandler({
    org.springframework.dao.TransientDataAccessException.class,
    org.springframework.dao.DataAccessResourceFailureException.class
  })
  public ResponseEntity<?> unavailableDatabase(
      org.springframework.dao.DataAccessException error,
      jakarta.servlet.http.HttpServletRequest request) {
    return authorizationErrors.response(request, "temporarily_unavailable");
  }

  @ExceptionHandler(OAuthRedirectException.class)
  public ResponseEntity<Void> handleRedirect(OAuthRedirectException e) {
    URI loc = OAuthUris.response(e.getRedirectUri(), "error", e.getCode(), e.getState());
    return ResponseEntity.status(HttpStatus.FOUND).location(loc).build();
  }

  @ExceptionHandler(OAuthJsonException.class)
  public ResponseEntity<?> handleJson(
      OAuthJsonException e, jakarta.servlet.http.HttpServletRequest request) {
    return authorizationErrors.response(request, e.getCode());
  }

  @ExceptionHandler(es.construk.authserver.exception.OAuthPayloadTooLargeException.class)
  public ResponseEntity<Map<String, Object>> payloadTooLarge() {
    return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
        .cacheControl(CacheControl.noStore())
        .body(Map.of("error", "invalid_request"));
  }

  @ExceptionHandler(es.construk.authserver.exception.UnsupportedResponseModeException.class)
  public ResponseEntity<Void> unsupportedResponseMode() {
    return ResponseEntity.badRequest().build();
  }

  @ExceptionHandler(OAuthClientAuthException.class)
  public ResponseEntity<Map<String, Object>> handleClientAuth(OAuthClientAuthException e) {
    HttpHeaders headers = new HttpHeaders();
    headers.add(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"token\", error=\"invalid_client\"");
    return new ResponseEntity<>(Map.of("error", e.getCode()), headers, HttpStatus.UNAUTHORIZED);
  }

  @ExceptionHandler(
      es.construk.authserver.service.ClientAuthenticationService.ClientAuthenticationBusyException
          .class)
  public ResponseEntity<Map<String, Object>> clientAuthenticationBusy() {
    return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
        .header(HttpHeaders.RETRY_AFTER, "1")
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("error", "temporarily_unavailable"));
  }

  @ExceptionHandler(ClientRateLimitExceededException.class)
  public ResponseEntity<Map<String, Object>> clientRateLimited() {
    return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
        .header(HttpHeaders.RETRY_AFTER, "60")
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("error", "temporarily_unavailable"));
  }
}
