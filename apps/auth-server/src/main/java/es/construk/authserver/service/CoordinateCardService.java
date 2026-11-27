package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.CoordinateCardMeta;
import es.construk.authserver.jpa.repository.CoordinateCardMetaRepository;
import es.construk.authserver.jpa.repository.CoordinateCellRepository;
import java.security.SecureRandom;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class CoordinateCardService {
  private final CoordinateCellRepository repo;
  private final CoordinateCardMetaRepository metaRepo;
  private final PasswordEncoder passwordEncoder;
  private static final SecureRandom RANDOM = new SecureRandom();

  public boolean verifyCell(String userId, String cell, String input) {
    if (cell == null || input == null) return false;
    var meta = metadata(userId);
    if (!valid(meta)) return false;
    return repo.findByUserIdAndVersionAndCell(userId, meta.getActiveVersion(), cell)
        .map(coordinate -> passwordEncoder.matches(input.strip(), coordinate.getValueHash()))
        .orElse(false);
  }

  public String randomCell(String userId) {
    var meta = metadata(userId);
    if (!valid(meta))
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "No hay una tarjeta de coordenadas activa y valida");
    char row = meta.getRowLabels().charAt(RANDOM.nextInt(meta.getRows()));
    int column = RANDOM.nextInt(meta.getCols()) + meta.getColStart();
    return row + String.valueOf(column);
  }

  /** Whether the person holds an active, well-formed card to answer a challenge with. */
  public boolean hasActiveCard(String userId) {
    return valid(metadata(userId));
  }

  private CoordinateCardMeta metadata(String userId) {
    if (userId == null || userId.isBlank()) return null;
    return metaRepo.findById(userId).orElse(null);
  }

  private boolean valid(CoordinateCardMeta meta) {
    return meta != null
        && meta.getActiveVersion() > 0
        && meta.getRowLabels() != null
        && !meta.getRowLabels().isBlank()
        && meta.getRows() > 0
        && meta.getRows() <= 64
        && meta.getRows() <= meta.getRowLabels().length()
        && meta.getCols() > 0
        && meta.getCols() <= 100
        && meta.getColStart() > 0
        && meta.getColStart() <= 1000;
  }
}
