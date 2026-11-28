package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AppSelfRegistration;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AppSelfRegistrationRepository extends JpaRepository<AppSelfRegistration, Long> {
  boolean existsByDefaultRoleId(Long defaultRoleId);
}
