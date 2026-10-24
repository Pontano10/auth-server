package es.construk.authserver.service;

import es.construk.authserver.data.request.CoordinateCardPolicyUpdateRequest;
import es.construk.authserver.jpa.entity.CoordinateCardPolicy;
import es.construk.authserver.jpa.repository.CoordinateCardPolicyRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class CoordinateCardPolicyService {

  private static final int POLICY_ID = 1;

  private final CoordinateCardPolicyRepository policyRepo;

  @Transactional(readOnly = true)
  public CoordinateCardPolicy policy() {
    return policyRepo
        .findById(POLICY_ID)
        .orElseGet(
            () -> {
              CoordinateCardPolicy p = new CoordinateCardPolicy();
              p.setId(POLICY_ID);
              p.setRows(5);
              p.setCols(10);
              p.setRowLabels("ABCDE");
              p.setColStart(1);
              p.setValueLength(2);
              p.setAlphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
              return p;
            });
  }

  @Transactional
  public CoordinateCardPolicy update(CoordinateCardPolicyUpdateRequest req) {
    String rowLabels = req.rowLabels() == null ? "" : req.rowLabels().trim();
    String alphabet = req.alphabet() == null ? "" : req.alphabet().trim();

    if (rowLabels.isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "rowLabels es obligatorio");
    }
    if (alphabet.isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "alphabet es obligatorio");
    }
    if (req.valueLength() <= 0 || req.valueLength() > 12) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "valueLength inválido");
    }
    if (req.colStart() <= 0) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "colStart inválido");
    }
    if (rowLabels.length() < req.rowCount()) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "rowLabels no cubre rowCount");
    }
    if (req.rowCount() < 1
        || req.colCount() < 1
        || (long) req.rowCount() * req.colCount() > 200
        || rowLabels.length() > 64
        || alphabet.length() > 128
        || req.colStart() > 1000
        || rowLabels.chars().distinct().count() != rowLabels.length()
        || alphabet.chars().distinct().count() < 10) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "Layout o alfabeto de tarjeta no válido");
    }

    CoordinateCardPolicy p =
        policyRepo
            .findById(POLICY_ID)
            .orElseGet(
                () -> {
                  CoordinateCardPolicy x = new CoordinateCardPolicy();
                  x.setId(POLICY_ID);
                  return x;
                });
    p.setRows(req.rowCount());
    p.setCols(req.colCount());
    p.setRowLabels(rowLabels);
    p.setColStart(req.colStart());
    p.setValueLength(req.valueLength());
    p.setAlphabet(alphabet);
    return policyRepo.save(p);
  }
}
