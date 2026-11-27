package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Invitation;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

public interface InvitationRepository extends JpaRepository<Invitation, String> {
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select i from Invitation i where i.id = :id")
  Optional<Invitation> findByIdForUpdate(String id);

  @Query(
      "select i from Invitation i where i.acceptedAt is null and i.revokedAt is null"
          + " and i.expiresAt > :now order by i.createdAt desc")
  List<Invitation> findPending(Instant now);

  @Query(
      "select i from Invitation i where i.acceptedAt is null and i.revokedAt is null"
          + " and i.expiresAt > :now and i.invitedBy = :invitedBy order by i.createdAt desc")
  List<Invitation> findPendingBy(String invitedBy, Instant now);

  @Query(
      "select i from Invitation i where i.acceptedAt is null and i.revokedAt is null"
          + " and i.expiresAt > :now and lower(i.email) = lower(:email)")
  List<Invitation> findPendingForEmail(String email, Instant now);

  @Query(
      "select i from Invitation i where i.acceptedAt is null and i.revokedAt is null"
          + " and i.expiresAt > :now and i.appCode = :appCode order by i.createdAt desc")
  List<Invitation> findPendingForApp(String appCode, Instant now);
}
