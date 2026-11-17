package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.App;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AppRepository extends JpaRepository<App, Long> {
    Optional<App> findByCode(String code);

    /** Locks the app row: serialises per-app settings written by concurrent admins. */
    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("select a from App a where a.code = :code")
    Optional<App> findByCodeForUpdate(
        @org.springframework.data.repository.query.Param("code") String code);
}
