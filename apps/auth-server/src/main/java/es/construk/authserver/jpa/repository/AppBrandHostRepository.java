package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AppBrandHost;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AppBrandHostRepository extends JpaRepository<AppBrandHost, Long> {
  Optional<AppBrandHost> findByAppIdAndHost(Long appId, String host);
}
