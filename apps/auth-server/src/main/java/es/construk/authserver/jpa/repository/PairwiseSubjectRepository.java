package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.PairwiseSubject;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PairwiseSubjectRepository extends JpaRepository<PairwiseSubject, String> {
  Optional<PairwiseSubject> findByUserIdAndSectorIdentifier(String userId, String sectorIdentifier);

  Optional<PairwiseSubject> findBySectorIdentifierAndSubject(
      String sectorIdentifier, String subject);

  @Modifying(flushAutomatically = true)
  @Query(
      value =
          "insert into oidc_pairwise_subject (id, user_id, sector_identifier, subject, created_at)"
              + " values (:id, :userId, :sector, :subject, :createdAt)"
              + " on conflict (user_id, sector_identifier) do nothing",
      nativeQuery = true)
  int insertIfAbsent(
      @Param("id") String id,
      @Param("userId") String userId,
      @Param("sector") String sector,
      @Param("subject") String subject,
      @Param("createdAt") java.time.Instant createdAt);
}
