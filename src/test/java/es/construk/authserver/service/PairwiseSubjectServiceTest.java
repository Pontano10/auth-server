package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.PairwiseSubject;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.PairwiseSubjectRepository;
import java.time.Instant;
import java.util.*;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.ApplicationArguments;
import org.springframework.test.util.ReflectionTestUtils;

class PairwiseSubjectServiceTest {
  private final ClientRepository clients = mock(ClientRepository.class);
  private final PairwiseSubjectRepository repository = mock(PairwiseSubjectRepository.class);
  private final SectorIdentifierPolicy sectors = mock(SectorIdentifierPolicy.class);
  private final Map<String, PairwiseSubject> mappings = new HashMap<>();
  private Client clientA;
  private Client clientB;
  private Client clientC;

  @BeforeEach
  void setup() {
    clientA = pairwiseClient("client-a");
    clientB = pairwiseClient("client-b");
    clientC = pairwiseClient("client-c");
    when(clients.findByClientIdForUpdate(anyString()))
        .thenAnswer(
            invocation -> {
              String id = invocation.getArgument(0);
              return Optional.ofNullable(
                  id.equals(clientA.getClientId())
                      ? clientA
                      : id.equals(clientB.getClientId()) ? clientB : clientC);
            });
    when(clients.findById(anyString()))
        .thenAnswer(
            invocation -> {
              String id = invocation.getArgument(0);
              return Optional.ofNullable(
                  id.equals(clientA.getClientId())
                      ? clientA
                      : id.equals(clientB.getClientId())
                          ? clientB
                          : id.equals(clientC.getClientId()) ? clientC : null);
            });
    when(sectors.sectorIdentifier(any()))
        .thenAnswer(
            invocation ->
                invocation.getArgument(0, Client.class).getClientId().equals(clientA.getClientId())
                    ? "sector-a.example"
                    : invocation.getArgument(0, Client.class).getClientId().equals(clientC.getClientId())
                        ? "sector-a.example"
                        : "sector-b.example");
    when(repository.findByUserIdAndSectorIdentifier(anyString(), anyString()))
        .thenAnswer(
            invocation ->
                Optional.ofNullable(
                    mappings.get(key(invocation.getArgument(0), invocation.getArgument(1)))));
    when(repository.findBySectorIdentifierAndSubject(anyString(), anyString()))
        .thenAnswer(
            invocation ->
                mappings.values().stream()
                    .filter(
                        mapping ->
                            mapping.getSectorIdentifier().equals(invocation.getArgument(0))
                                && mapping.getSubject().equals(invocation.getArgument(1)))
                    .findFirst());
    when(repository.insertIfAbsent(anyString(), anyString(), anyString(), anyString(), any()))
        .thenAnswer(
            invocation -> {
              String userId = invocation.getArgument(1);
              String sector = invocation.getArgument(2);
              PairwiseSubject mapping = new PairwiseSubject();
              mapping.setId(invocation.getArgument(0));
              mapping.setUserId(userId);
              mapping.setSectorIdentifier(sector);
              mapping.setSubject(invocation.getArgument(3));
              mapping.setCreatedAt(Instant.now());
              return mappings.putIfAbsent(key(userId, sector), mapping) == null ? 1 : 0;
            });
  }

  @Test
  void createsStableOpaqueSubjectsPerSectorAndReusesThemAcrossClientsInThatSector() {
    PairwiseSubjectService service = service("A".repeat(32));

    String first = service.subjectForIssuance(clientA, "local-user-123");
    String repeat = service.subjectForIssuance(clientA, "local-user-123");
    String otherClient = service.subjectForIssuance(clientC, "local-user-123");
    String otherSector = service.subjectForIssuance(clientB, "another-user");

    assertEquals(first, repeat);
    assertEquals(first, otherClient);
    assertNotEquals("local-user-123", first);
    assertNotEquals(first, service.subjectForIssuance(clientB, "local-user-123"));
    assertNotEquals(first, otherSector);
    assertEquals(43, first.length());
    assertTrue(clientA.isSubjectIdentifierIssued());
  }

  @Test
  void storedMappingSurvivesKeyRotationAndResolvesOnlyInsideItsSector() {
    PairwiseSubjectService original = service("A".repeat(32));
    String oldSubject = original.subjectForIssuance(clientA, "user-7");
    PairwiseSubjectService rotated = service("B".repeat(32));

    assertEquals(oldSubject, rotated.subjectForIssuance(clientA, "user-7"));
    assertEquals("user-7", rotated.internalUserId("client-a", oldSubject));
    assertNull(rotated.internalUserId("client-b", oldSubject));
    assertNull(rotated.internalUserId("missing-client", oldSubject));
    assertNull(rotated.internalUserId("client-a", "unknown-subject"));
  }

  @Test
  void refreshesTheLockedClientRegistrationBeforeIssuingSubjects() {
    PairwiseSubjectService service = service("A".repeat(32));
    EntityManager entityManager = mock(EntityManager.class);
    ReflectionTestUtils.setField(service, "entityManager", entityManager);

    service.subjectForIssuance(clientA, "user-8");

    verify(entityManager).refresh(clientA, LockModeType.PESSIMISTIC_WRITE);
  }

  @Test
  void refusesIssuanceWhenTheClientRegistrationNoLongerExists() {
    PairwiseSubjectService service = service("A".repeat(32));
    Client removed = pairwiseClient("removed-client");
    when(clients.findByClientIdForUpdate("removed-client")).thenReturn(Optional.empty());

    assertThrows(
        IllegalStateException.class, () -> service.subjectForIssuance(removed, "user-9"));
  }

  @Test
  void publicSubjectDoesNotNeedSecretAndStillFreezesItsPolicyAtFirstIssuance() {
    OidcProperties properties = new OidcProperties();
    properties.setPairwiseSubjectSecret(" ");
    clientA.setSubjectType(SubjectType.PUBLIC);
    PairwiseSubjectService service =
        new PairwiseSubjectService(properties, sectors, repository, clients);

    assertEquals("user-public", service.subjectForIssuance(clientA, "user-public"));
    assertEquals("user-public", service.subjectForExisting(clientA, "user-public"));
    assertEquals("user-public", service.internalUserId("client-a", "user-public"));
    assertTrue(clientA.isSubjectIdentifierIssued());
    assertFalse(properties.supportsPairwiseSubjects());
  }

  @Test
  void pairwiseClientsRequireTheSecretAtStartupAndValidSectorSettings() throws Exception {
    OidcProperties properties = new OidcProperties();
    when(clients.findAllBySubjectType(SubjectType.PAIRWISE)).thenReturn(List.of(clientA));
    var disabled = new PairwiseSubjectService(properties, sectors, repository, clients);
    assertThrows(IllegalStateException.class, () -> disabled.run(mock(ApplicationArguments.class)));

    PairwiseSubjectService enabled = service("C".repeat(32));
    enabled.run(mock(ApplicationArguments.class));
    verify(sectors).sectorIdentifier(clientA);
  }

  @Test
  void registrationValidationSeparatesNetworkValidationFromStoredValidation() {
    PairwiseSubjectService service = service("D".repeat(32));
    service.validateRegistration(clientA);
    service.validateStoredRegistration(clientA);
    verify(sectors).validateAndResolve(clientA);
    verify(sectors).sectorIdentifier(clientA);

    clientA.setSubjectType(SubjectType.PUBLIC);
    clientA.setSectorIdentifierUri("https://sector.example/sector.json");
    assertThrows(IllegalArgumentException.class, () -> service.validateRegistration(clientA));
    assertThrows(IllegalArgumentException.class, () -> service.validateStoredRegistration(clientA));
  }

  private PairwiseSubjectService service(String secret) {
    OidcProperties properties = new OidcProperties();
    properties.setIssuer("https://issuer.example");
    properties.setPairwiseSubjectSecret(secret);
    return new PairwiseSubjectService(properties, sectors, repository, clients);
  }

  private static Client pairwiseClient(String id) {
    Client client = new Client(id);
    client.setSubjectType(SubjectType.PAIRWISE);
    return client;
  }

  private static String key(String userId, String sector) {
    return userId + "|" + sector;
  }
}
