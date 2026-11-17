package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.RegistrationRequest;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

public interface RegistrationRequestRepository extends JpaRepository<RegistrationRequest, String> {
  /** Unconsumed requests past their expiry (with their sealed address); consumed ones keep the terms evidence. */
  long deleteByConsumedAtIsNullAndExpiresAtBefore(Instant before);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select r from RegistrationRequest r where r.id = :id")
  Optional<RegistrationRequest> findByIdForUpdate(String id);

  @Query(
      "select r from RegistrationRequest r where r.appId = :appId and r.emailHash = :emailHash"
          + " and r.consumedAt is null and r.revokedAt is null and r.expiresAt > :now")
  List<RegistrationRequest> findPending(Long appId, String emailHash, Instant now);
}
