package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AppBrand;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AppBrandRepository extends JpaRepository<AppBrand, Long> {
  Optional<AppBrand> findByAppIdAndSlug(Long appId, String slug);

  List<AppBrand> findByAppIdOrderBySlug(Long appId);

  long countByAppId(Long appId);
}
