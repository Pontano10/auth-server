package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.App;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AppRepository extends JpaRepository<App, Long> {
    Optional<App> findByCode(String code);
}
