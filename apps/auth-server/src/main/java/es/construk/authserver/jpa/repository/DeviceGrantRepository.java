package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.DeviceGrant;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface DeviceGrantRepository extends JpaRepository<DeviceGrant, String> {
  Optional<DeviceGrant> findByUserCodeHash(String userCodeHash);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select d from DeviceGrant d where d.deviceCodeHash = :hash")
  Optional<DeviceGrant> findByDeviceCodeHashForUpdate(@Param("hash") String hash);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select d from DeviceGrant d where d.id = :id")
  Optional<DeviceGrant> findByIdForUpdate(@Param("id") String id);
}
