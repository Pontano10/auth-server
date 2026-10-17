package es.construk.authserver.service;

import es.construk.authserver.data.response.CoordinateCardGenerateResponse;
import es.construk.authserver.data.response.CoordinateCardStatusResponse;
import es.construk.authserver.jpa.entity.CoordinateCardMeta;
import es.construk.authserver.jpa.entity.CoordinateCell;
import es.construk.authserver.jpa.repository.CoordinateCardMetaRepository;
import es.construk.authserver.jpa.repository.CoordinateCellRepository;
import es.construk.authserver.jpa.repository.UserRepository;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AdminCoordinateCardService {

  private final UserRepository userRepository;
  private final CoordinateCellRepository cellRepository;
  private final CoordinateCardMetaRepository metaRepository;
  private final CoordinateCardPolicyService policyService;
  private final PasswordEncoder passwordEncoder;
  private final AuthorizationRevocationService revocation;

  private static final SecureRandom RND = new SecureRandom();

  @Transactional(readOnly = true)
  public CoordinateCardStatusResponse status(String userId) {
    return metaRepository
        .findById(userId)
        .map(
            m -> new CoordinateCardStatusResponse(true, m.getActiveVersion(), m.getLastRotatedAt()))
        .orElseGet(() -> new CoordinateCardStatusResponse(false, 0, null));
  }

  @Transactional
  public CoordinateCardGenerateResponse generateInitial(
      String userId, boolean revokeSessions, String actorUserId) {
    var user =
        userRepository
            .findByUserIdForUpdate(userId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    if (EmailIdentityService.emailFactor(user))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "El factor por correo ya está configurado");
    if (metaRepository.existsById(userId))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "Reponer una tarjeta requiere recuperación de factores");
    return generateOrRotate(userId, revokeSessions, actorUserId);
  }

  @Transactional
  public CoordinateCardGenerateResponse generateOrRotate(
      String userId, boolean revokeSessions, String actorUserId) {
    if (userRepository.findByUserIdForUpdate(userId).isEmpty()) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Usuario no encontrado");
    }

    var policy = policyService.policy();

    CoordinateCardMeta meta =
        metaRepository
            .findById(userId)
            .orElseGet(
                () -> {
                  CoordinateCardMeta m = new CoordinateCardMeta();
                  m.setUserId(userId);
                  m.setActiveVersion(0);
                  return m;
                });
    if (meta.getActiveVersion() == Integer.MAX_VALUE)
      throw new ResponseStatusException(HttpStatus.CONFLICT, "Versión de tarjeta agotada");
    int nextVersion = meta.getActiveVersion() + 1;

    Map<String, String> plainCells =
        generatePlainCells(
            policy.getRows(),
            policy.getCols(),
            policy.getRowLabels(),
            policy.getColStart(),
            policy.getValueLength(),
            policy.getAlphabet());

    Instant now = Instant.now();
    for (var e : plainCells.entrySet()) {
      String cell = e.getKey();
      String value = e.getValue();
      CoordinateCell entity = new CoordinateCell();
      entity.setUserId(userId);
      entity.setVersion(nextVersion);
      entity.setCell(cell);
      entity.setValueHash(passwordEncoder.encode(value));
      entity.setCreatedAt(now);
      cellRepository.save(entity);
    }

    meta.setActiveVersion(nextVersion);
    meta.setRows(policy.getRows());
    meta.setCols(policy.getCols());
    meta.setRowLabels(policy.getRowLabels());
    meta.setColStart(policy.getColStart());
    meta.setValueLength(policy.getValueLength());
    meta.setAlphabet(policy.getAlphabet());
    if (meta.getCreatedAt() == null) {
      meta.setCreatedAt(now);
    }
    meta.setUpdatedAt(now);
    meta.setLastRotatedAt(now);
    meta.setLastRotatedBy(actorUserId);
    metaRepository.save(meta);

    boolean sessionsRevoked = false;
    if (revokeSessions) {
      revocation.revokeForUser(userId);
      sessionsRevoked = true;
    }

    return new CoordinateCardGenerateResponse(
        userId,
        nextVersion,
        meta.getRows(),
        meta.getCols(),
        meta.getRowLabels(),
        meta.getColStart(),
        meta.getValueLength(),
        plainCells,
        sessionsRevoked,
        now);
  }

  private Map<String, String> generatePlainCells(
      int rows, int cols, String rowLabels, int colStart, int valueLength, String alphabet) {
    if (rows <= 0 || cols <= 0 || (long) rows * cols > 200)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Layout inválido");
    if (rowLabels == null || rowLabels.isBlank())
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Layout inválido");
    if (rowLabels.length() < rows)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "row_labels no cubre rows");
    if (colStart <= 0 || colStart > 1000)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "col_start inválido");
    if (valueLength <= 0 || valueLength > 12)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "value_length inválido");
    if (alphabet == null
        || alphabet.length() < 10
        || alphabet.length() > 128
        || alphabet.chars().distinct().count() != alphabet.length())
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "alphabet inválido");
    if (rowLabels.chars().distinct().count() != rowLabels.length())
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "row_labels inválido");

    Map<String, String> out = new LinkedHashMap<>();
    for (int r = 0; r < rows; r++) {
      char row = rowLabels.charAt(r);
      for (int c = 0; c < cols; c++) {
        int col = colStart + c;
        String cell = row + String.valueOf(col);
        out.put(cell, randomCode(valueLength, alphabet));
      }
    }
    return out;
  }

  private static String randomCode(int length, String alphabet) {
    StringBuilder sb = new StringBuilder(length);
    for (int i = 0; i < length; i++) {
      int idx = RND.nextInt(alphabet.length());
      sb.append(alphabet.charAt(idx));
    }
    return sb.toString();
  }
}
