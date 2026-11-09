package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.IdentityProvider;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IdentityProviderRepository extends JpaRepository<IdentityProvider, String> {
  List<IdentityProvider> findByEnabledTrueOrderByName();
}
