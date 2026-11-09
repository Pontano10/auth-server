package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.ExternalIdentity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ExternalIdentityRepository extends JpaRepository<ExternalIdentity, String> {
  Optional<ExternalIdentity> findByIdpSlugAndSubject(String idpSlug, String subject);

  List<ExternalIdentity> findByUserIdOrderByLinkedAt(String userId);

  Optional<ExternalIdentity> findByIdAndUserId(String id, String userId);
}
