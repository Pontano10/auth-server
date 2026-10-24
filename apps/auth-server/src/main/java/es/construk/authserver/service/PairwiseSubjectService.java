package es.construk.authserver.service;

import es.construk.authserver.config.OidcProperties;
import es.construk.authserver.data.internal.SubjectType;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.PairwiseSubject;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.PairwiseSubjectRepository;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import org.springframework.dao.DataIntegrityViolationException;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Creates stable, non-reversible OIDC pairwise subjects and resolves them for OP-owned APIs. */
@Service
@RequiredArgsConstructor
public class PairwiseSubjectService implements ApplicationRunner {
  private static final String HMAC_ALGORITHM = "HmacSHA256";
  private static final byte[] DOMAIN = "oidc-pairwise-subject-v1".getBytes(StandardCharsets.US_ASCII);

  private final OidcProperties properties;
  private final SectorIdentifierPolicy sectors;
  private final PairwiseSubjectRepository subjects;
  private final ClientRepository clients;
  @PersistenceContext private EntityManager entityManager;

  /** Called when an authorization code or refresh token issues an identity for a client. */
  @Transactional
  public String subjectForIssuance(Client client, String userId) {
    Client registration =
        clients
            .findByClientIdForUpdate(client.getClientId())
            .orElseThrow(() -> new IllegalStateException("Client registration no longer exists"));
    if (entityManager != null)
      entityManager.refresh(registration, LockModeType.PESSIMISTIC_WRITE);
    if (registration.getSubjectType() != client.getSubjectType())
      throw new IllegalStateException("Client subject policy changed during token issuance");
    registration.setSubjectIdentifierIssued(true);
    if (!isPairwise(registration)) return userId;
    requireEnabled();
    String sector = sectors.sectorIdentifier(registration);
    return subjects
        .findByUserIdAndSectorIdentifier(userId, sector)
        .map(PairwiseSubject::getSubject)
        .orElseGet(() -> createMapping(userId, sector));
  }

  /** Called by introspection and logout for subjects already issued to the client. */
  @Transactional(readOnly = true)
  public String subjectForExisting(Client client, String userId) {
    if (!isPairwise(client)) return userId;
    requireEnabled();
    String sector = sectors.sectorIdentifier(client);
    return subjects
        .findByUserIdAndSectorIdentifier(userId, sector)
        .map(PairwiseSubject::getSubject)
        .orElseThrow(() -> new IllegalStateException("Pairwise subject mapping does not exist"));
  }

  /** Converts an OIDC subject back to its OP-local identity for protected OP APIs only. */
  @Transactional(readOnly = true)
  public String internalUserId(String clientId, String subject) {
    if (clientId == null || subject == null || subject.isBlank()) return null;
    Client client = clients.findById(clientId).orElse(null);
    if (client == null) return null;
    if (!isPairwise(client)) return subject;
    requireEnabled();
    return subjects
        .findBySectorIdentifierAndSubject(sectors.sectorIdentifier(client), subject)
        .map(PairwiseSubject::getUserId)
        .orElse(null);
  }

  public void validateRegistration(Client client) {
    if (!isPairwise(client)) {
      if (client.getSectorIdentifierUri() != null && !client.getSectorIdentifierUri().isBlank())
        throw new IllegalArgumentException("sector_identifier_uri solo aplica a subject_type pairwise");
      return;
    }
    requireEnabled();
    sectors.validateAndResolve(client);
  }

  /** Validate persisted settings on each update without refetching the remote sector document. */
  public void validateStoredRegistration(Client client) {
    if (isPairwise(client)) {
      requireEnabled();
      sectors.sectorIdentifier(client);
    } else if (client.getSectorIdentifierUri() != null
        && !client.getSectorIdentifierUri().isBlank()) {
      throw new IllegalArgumentException(
          "sector_identifier_uri solo aplica a subject_type pairwise");
    }
  }

  public String sectorIdentifier(Client client) {
    return sectors.sectorIdentifier(client);
  }

  @Override
  @Transactional(readOnly = true)
  public void run(ApplicationArguments args) {
    var pairwiseClients = clients.findAllBySubjectType(SubjectType.PAIRWISE);
    if (!pairwiseClients.isEmpty() && !properties.supportsPairwiseSubjects())
      throw new IllegalStateException(
          "Existing pairwise clients require oidc.pairwise-subject-secret to be configured");
    for (Client client : pairwiseClients) sectors.sectorIdentifier(client);
  }

  private String createMapping(String userId, String sector) {
    String derivedSubject = deriveSubject(userId, sector);
    try {
      subjects.insertIfAbsent(UUID.randomUUID().toString(), userId, sector, derivedSubject, Instant.now());
    } catch (DataIntegrityViolationException ex) {
      // A collision across different local accounts must fail closed, never disclose one account
      // under another account's already assigned identifier.
      throw new IllegalStateException("Pairwise subject uniqueness constraint failed", ex);
    }
    return subjects
        .findByUserIdAndSectorIdentifier(userId, sector)
        .map(PairwiseSubject::getSubject)
        .orElseThrow(() -> new IllegalStateException("Pairwise subject mapping was not persisted"));
  }

  private String deriveSubject(String userId, String sector) {
    try {
      Mac mac = Mac.getInstance(HMAC_ALGORITHM);
      mac.init(
          new SecretKeySpec(
              properties.getPairwiseSubjectSecret().getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
      update(mac, DOMAIN);
      update(mac, properties.getIssuer().getBytes(StandardCharsets.UTF_8));
      update(mac, sector.getBytes(StandardCharsets.UTF_8));
      update(mac, userId.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal());
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("Unable to calculate pairwise subject", ex);
    }
  }

  private static void update(Mac mac, byte[] value) {
    mac.update((byte) (value.length >>> 24));
    mac.update((byte) (value.length >>> 16));
    mac.update((byte) (value.length >>> 8));
    mac.update((byte) value.length);
    mac.update(value);
  }

  private void requireEnabled() {
    if (!properties.supportsPairwiseSubjects())
      throw new IllegalStateException("Pairwise subjects are disabled: configure the server secret");
  }

  private static boolean isPairwise(Client client) {
    return client.getSubjectType() == SubjectType.PAIRWISE;
  }
}
