package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Key;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface KeyRepository extends JpaRepository<Key, String> {
    List<Key> findByPublishedTrueOrderByCreatedAtDesc();

    List<Key> findByActiveTrue();

    Optional<Key> findFirstByActiveTrueOrderByCreatedAtDesc();
}
