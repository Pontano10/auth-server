package es.construk.authserver.service;

import es.construk.authserver.data.response.OpSessionResponse;
import es.construk.authserver.data.response.PagedResponse;
import es.construk.authserver.data.response.SessionResponse;
import es.construk.authserver.jpa.entity.Token;
import es.construk.authserver.jpa.entity.TokenFamily;
import es.construk.authserver.jpa.repository.OpSessionRepository;
import es.construk.authserver.jpa.repository.TokenFamilyRepository;
import es.construk.authserver.jpa.repository.TokenRepository;
import es.construk.authserver.util.TokenDigests;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminSessionService {
  private final TokenRepository tokenRepository;
  private final AuditLogService auditLogService;
  private final GrantLifecycleService grants;
  private final TokenFamilyRepository families;
  private final OpSessionRepository opSessions;

  public record CurrentSession(String userId, String familyId, String opSessionId) {}

  @Transactional(readOnly = true)
  public CurrentSession currentSession(String accessToken) {
    if (!TokenDigests.isToken(accessToken)) return null;
    return tokenRepository
        .findByAccessToken(TokenDigests.digest(accessToken))
        .map(
            t ->
                new CurrentSession(
                    t.getUser().getUserId(),
                    t.getFamilyId(),
                    t.getFamily().getGrant().getBinding() == null
                        ? null
                        : t.getFamily().getGrant().getBinding().getSession().getId()))
        .orElse(null);
  }

  @Transactional(readOnly = true)
  public PagedResponse<SessionResponse> sessions(
      String userId, int page, int size, CurrentSession current) {
    var request = pageRequest(page, size, "createdAt");
    Instant now = Instant.now();
    var found = families.findUsablePage(userId, now, request);
    Map<String, Token> active = new LinkedHashMap<>();
    if (!found.isEmpty()) {
      for (Token t :
          tokenRepository.findUsableByFamilies(
              found.stream().map(TokenFamily::getId).toList(), now)) {
        active.merge(
            t.getFamilyId(),
            t,
            (a, b) ->
                Comparator.comparing(Token::getCreatedAt).thenComparing(Token::getId).compare(a, b)
                        > 0
                    ? a
                    : b);
      }
    }
    // Preserve the database order, including the stable id tie-breaker.
    var items =
        found.stream()
            .map(f -> active.get(f.getId()))
            .filter(Objects::nonNull)
            .map(t -> toResponse(t, now, current))
            .toList();
    return new PagedResponse<>(items, found.getTotalElements(), page, size);
  }

  @Transactional(readOnly = true)
  public PagedResponse<OpSessionResponse> devices(
      String userId, int page, int size, CurrentSession current) {
    var found = opSessions.findByUserUserId(userId, pageRequest(page, size, "createdAt"));
    Instant now = Instant.now();
    var items =
        found.stream()
            .map(
                op -> {
                  String state =
                      op.getRevokedAt() != null
                          ? "REVOKED"
                          : !op.getUser().isEnabled()
                                  || op.getSecurityEpoch() != op.getUser().getSecurityEpoch()
                              ? "INVALIDATED"
                              : !op.getExpiresAt().isAfter(now)
                                      || !op.getAbsoluteExpiresAt().isAfter(now)
                                  ? "EXPIRED"
                                  : "ACTIVE";
                  return new OpSessionResponse(
                      op.getId(),
                      op.getDeviceLabel(),
                      op.getCreatedAt(),
                      op.getAuthenticatedAt(),
                      op.getLastSeenAt(),
                      op.getExpiresAt().isBefore(op.getAbsoluteExpiresAt())
                          ? op.getExpiresAt()
                          : op.getAbsoluteExpiresAt(),
                      op.getAbsoluteExpiresAt(),
                      state,
                      op.getRevokedAt(),
                      op.getRevocationReason(),
                      current != null
                          && userId.equals(current.userId())
                          && op.getId().equals(current.opSessionId()),
                      op.getDescription());
                })
            .toList();
    return new PagedResponse<>(items, found.getTotalElements(), page, size);
  }

  private static PageRequest pageRequest(int page, int size, String order) {
    if (page < 0 || page > 1000000 || size < 1 || size > 100)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Paginación fuera de rango");
    return PageRequest.of(page, size, Sort.by(Sort.Order.desc(order), Sort.Order.asc("id")));
  }

  @Transactional(isolation = Isolation.READ_COMMITTED)
  public void revokeSession(String userId, String sessionId) {
    // Same lock order as refresh and RFC 7009: independent family, then credentials.
    // If refresh commits first its new token is included; if revocation commits first,
    // refresh observes the revoked token and cannot mint a descendant.
    TokenFamily family =
        grants
            .lock(sessionId)
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Sesión no encontrada"));
    if (!family.getGrant().getUser().getUserId().equals(userId)) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No puedes revocar esta sesión");
    }
    grants.revokeLocked(family, "USER_REVOKED");
    var client = family.getGrant().getClient();
    auditLogService.record(
        "REVOKE_SESSION",
        "SESSION",
        sessionId,
        client.getApp() == null ? null : client.getApp().getCode(),
        null);
  }

  /** Longest description a person can give one of their browser sessions. */
  public static final int DESCRIPTION_MAX = 80;

  /**
   * Names one browser session so the person can tell it apart (for example «Portátil de casa»).
   * Blank removes the name. Control characters are rejected; the value is plain text everywhere.
   */
  @Transactional
  public String describeDevice(String userId, String sessionId, String description) {
    String value = description == null ? "" : description.strip();
    if (value.length() > DESCRIPTION_MAX || value.codePoints().anyMatch(Character::isISOControl))
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_description");
    var op =
        opSessions
            .findById(sessionId)
            .filter(found -> found.getUser().getUserId().equals(userId))
            .orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Sesión no encontrada"));
    op.setDescription(value.isEmpty() ? null : value);
    auditLogService.record("DESCRIBE_OP_SESSION", "OP_SESSION", sessionId, null, null);
    return op.getDescription();
  }

  private static boolean future(Instant expiry, Instant now) {
    return expiry != null && expiry.isAfter(now);
  }

  private static boolean renewable(Token token, Instant now) {
    return token.getRefreshToken() != null
        && token.getReplacedByRefreshId() == null
        && future(token.getRefreshExpiresAt(), now);
  }

  private SessionResponse toResponse(Token t, Instant now, CurrentSession current) {
    List<String> scopes =
        t.getScopes() == null ? List.of() : Arrays.asList(t.getScopes().split("\\s+"));
    boolean renewable = renewable(t, now);
    Instant expiresAt = t.getExpiresAt();
    if (renewable && (expiresAt == null || t.getRefreshExpiresAt().isAfter(expiresAt))) {
      expiresAt = t.getRefreshExpiresAt();
    }
    // Credentials cannot outlive their grant/family even if a deadline was shortened.
    if (t.getFamily().getExpiresAt().isBefore(expiresAt)) expiresAt = t.getFamily().getExpiresAt();
    if (t.getFamily().getGrant().getExpiresAt().isBefore(expiresAt))
      expiresAt = t.getFamily().getGrant().getExpiresAt();
    return new SessionResponse(
        t.getFamilyId(),
        t.getClient() != null ? t.getClient().getClientId() : null,
        appCode(t),
        scopes,
        t.getFamily().getGrant().getCreatedAt(),
        expiresAt,
        t.isRevoked(),
        t.getTokenType(),
        t.getExpiresAt(),
        t.getRefreshExpiresAt(),
        renewable,
        t.getFamily().getLastUsedAt(),
        renewable
            ? (future(t.getExpiresAt(), now) ? "ACCESS_AND_REFRESH" : "REFRESH_ONLY")
            : "ACCESS_ONLY",
        t.getFamily().getGrant().getBinding() == null
            ? null
            : t.getFamily().getGrant().getBinding().getSession().getId(),
        t.getAccessTokenFormat() == null ? null : t.getAccessTokenFormat().name(),
        current != null
            && t.getUser().getUserId().equals(current.userId())
            && t.getFamilyId().equals(current.familyId()));
  }

  private static String appCode(Token token) {
    return token.getClient() == null || token.getClient().getApp() == null
        ? null
        : token.getClient().getApp().getCode();
  }
}
