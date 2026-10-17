package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.data.request.CoordinateCardPolicyUpdateRequest;
import es.construk.authserver.jpa.entity.*;
import es.construk.authserver.jpa.repository.*;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class CoordinateCardCoverageTest extends AdminServiceFixture {
  final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

  @Test
  void policyRejectsEveryInvalidLayoutAndPersistsValidChanges() {
    var repo = mock(CoordinateCardPolicyRepository.class);
    var service = new CoordinateCardPolicyService(repo);
    assertEquals(5, service.policy().getRows());
    when(repo.save(any())).thenAnswer(i -> i.getArgument(0));
    for (String labels : Arrays.asList(null, " "))
      status(400, () -> service.update(request(2, 2, labels, 1, 2, alphabet)));
    for (String chars : Arrays.asList(null, " "))
      status(400, () -> service.update(request(2, 2, "AB", 1, 2, chars)));
    for (int length : new int[] {0, 13})
      status(400, () -> service.update(request(2, 2, "AB", 1, length, alphabet)));
    for (int start : new int[] {0, 1001})
      status(400, () -> service.update(request(2, 2, "AB", start, 2, alphabet)));
    status(400, () -> service.update(request(3, 2, "AB", 1, 2, alphabet)));
    status(400, () -> service.update(request(0, 2, "AB", 1, 2, alphabet)));
    status(400, () -> service.update(request(2, 0, "AB", 1, 2, alphabet)));
    status(400, () -> service.update(request(2, 101, "AB", 1, 2, alphabet)));
    status(400, () -> service.update(request(2, 2, "A".repeat(65), 1, 2, alphabet)));
    status(400, () -> service.update(request(2, 2, "AB", 1, 2, "A".repeat(129))));
    status(400, () -> service.update(request(2, 2, "AA", 1, 2, alphabet)));
    status(400, () -> service.update(request(2, 2, "AB", 1, 2, "short")));
    CoordinateCardPolicy p = service.update(request(2, 2, " AB ", 2, 3, alphabet));
    assertEquals("AB", p.getRowLabels());
    assertEquals(3, p.getValueLength());
    when(repo.findById(1)).thenReturn(Optional.of(p));
    assertSame(p, service.policy());
    assertSame(p, service.update(request(2, 3, "AB", 1, 2, alphabet)));
  }

  @Test
  void generationRotatesHashesAndRevokesSessionsOnlyWhenRequested() {
    var cells = mock(CoordinateCellRepository.class);
    var meta = mock(CoordinateCardMetaRepository.class);
    var policy = mock(CoordinateCardPolicyService.class);
    var service = new AdminCoordinateCardService(users, cells, meta, policy, encoder, revocation);
    when(policy.policy()).thenReturn(layout());
    assertFalse(service.status("user").exists());
    var generated = service.generateOrRotate("user", false, "admin");
    assertEquals(1, generated.version());
    assertEquals(4, generated.cells().size());
    assertFalse(generated.sessionsRevoked());
    generated
        .cells()
        .forEach(
            (cell, value) -> {
              assertTrue(cell.matches("[AB][12]"));
              assertEquals(3, value.length());
              assertTrue(value.chars().allMatch(c -> alphabet.indexOf(c) >= 0));
            });
    verify(cells, times(4))
        .save(
            argThat(
                c ->
                    c.getValueHash().startsWith("hash:")
                        && !c.getValueHash().equals(generated.cells().get(c.getCell()))));
    CoordinateCardMeta existing = new CoordinateCardMeta();
    existing.setActiveVersion(7);
    existing.setCreatedAt(Instant.EPOCH);
    when(meta.findById("user")).thenReturn(Optional.of(existing));
    assertTrue(service.status("user").exists());
    assertEquals(8, service.generateOrRotate("user", true, "admin").version());
    verify(revocation).revokeForUser("user");
    existing.setActiveVersion(Integer.MAX_VALUE);
    status(409, () -> service.generateOrRotate("user", false, "admin"));
    status(404, () -> service.generateOrRotate("missing", false, "admin"));
  }

  @Test
  void generationDefendsAgainstInvalidPersistedPolicies() {
    var policy = mock(CoordinateCardPolicyService.class);
    var service =
        new AdminCoordinateCardService(
            users,
            mock(CoordinateCellRepository.class),
            mock(CoordinateCardMetaRepository.class),
            policy,
            encoder,
            revocation);
    List<Consumer<CoordinateCardPolicy>> invalid =
        List.of(
            p -> p.setRows(0),
            p -> p.setCols(0),
            p -> p.setCols(101),
            p -> p.setRowLabels(null),
            p -> p.setRowLabels(" "),
            p -> p.setRowLabels("A"),
            p -> p.setColStart(0),
            p -> p.setColStart(1001),
            p -> p.setValueLength(0),
            p -> p.setValueLength(13),
            p -> p.setAlphabet(null),
            p -> p.setAlphabet("short"),
            p -> p.setAlphabet("A".repeat(129)),
            p -> p.setAlphabet("AAAAAAAAAA"),
            p -> p.setRowLabels("AA"));
    for (var mutation : invalid) {
      var p = layout();
      mutation.accept(p);
      when(policy.policy()).thenReturn(p);
      status(400, () -> service.generateOrRotate("user", false, "admin"));
    }
  }

  @Test
  void challengesRequireAnEnrolledCardAndUseItsActualVersionAndLayout() {
    var cells = mock(CoordinateCellRepository.class);
    var meta = mock(CoordinateCardMetaRepository.class);
    var service = new CoordinateCardService(cells, meta, encoder);
    for (String user : Arrays.asList(null, " ", "user")) {
      assertFalse(service.verifyCell(user, "A1", "abc"));
      status(409, () -> service.randomCell(user));
    }
    CoordinateCell cell = new CoordinateCell();
    cell.setValueHash("hash");
    when(cells.findByUserIdAndVersionAndCell("user", 1, "A1")).thenReturn(Optional.of(cell));
    when(encoder.matches("ABC", "hash")).thenReturn(true);
    // Old cells without enrollment metadata must not silently enable a card.
    assertFalse(service.verifyCell("user", "A1", " ABC "));
    verify(meta, never()).save(any());
    CoordinateCardMeta card = new CoordinateCardMeta();
    card.setActiveVersion(3);
    card.setRows(2);
    card.setCols(2);
    card.setRowLabels("XY");
    card.setColStart(5);
    when(meta.findById("user")).thenReturn(Optional.of(card));
    assertTrue(service.randomCell("user").matches("[XY][56]"));
    when(cells.findByUserIdAndVersionAndCell("user", 3, "X5")).thenReturn(Optional.of(cell));
    assertTrue(service.verifyCell("user", "X5", " ABC "));
    assertFalse(service.verifyCell("user", "A1", "ABC"));
    assertFalse(service.verifyCell("user", null, "ABC"));
    assertFalse(service.verifyCell("user", "X5", null));
    for (var mutation :
        List.<Consumer<CoordinateCardMeta>>of(
            m -> m.setActiveVersion(0),
            m -> m.setRowLabels(null),
            m -> m.setRowLabels(" "),
            m -> m.setRows(0),
            m -> m.setRows(65),
            m -> m.setRows(3),
            m -> m.setCols(0),
            m -> m.setCols(101),
            m -> m.setColStart(0),
            m -> m.setColStart(1001))) {
      card.setActiveVersion(3);
      card.setRows(2);
      card.setCols(2);
      card.setRowLabels("XY");
      card.setColStart(5);
      mutation.accept(card);
      assertFalse(service.verifyCell("user", "X5", "ABC"));
      status(409, () -> service.randomCell("user"));
    }
  }

  CoordinateCardPolicy layout() {
    var p = new CoordinateCardPolicy();
    p.setRows(2);
    p.setCols(2);
    p.setRowLabels("AB");
    p.setColStart(1);
    p.setValueLength(3);
    p.setAlphabet(alphabet);
    return p;
  }

  CoordinateCardPolicyUpdateRequest request(
      int rows, int cols, String labels, int start, int length, String chars) {
    return new CoordinateCardPolicyUpdateRequest(rows, cols, labels, start, length, chars);
  }
}
