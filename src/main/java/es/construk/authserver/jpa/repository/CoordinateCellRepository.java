package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.CoordinateCell;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface CoordinateCellRepository extends JpaRepository<CoordinateCell, Long> {
    Optional<CoordinateCell> findByUserIdAndVersionAndCell(String userId, int version, String cell);

    boolean existsByUserId(String userId);
}
