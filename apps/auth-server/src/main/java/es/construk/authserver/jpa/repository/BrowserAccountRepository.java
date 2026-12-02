package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.BrowserAccount;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface BrowserAccountRepository extends JpaRepository<BrowserAccount, String> {
  @EntityGraph(attributePaths = "user")
  List<BrowserAccount> findByDeviceHashOrderByLastUsedAtDesc(String deviceHash);

  Optional<BrowserAccount> findByDeviceHashAndUserUserId(String deviceHash, String userId);

  Optional<BrowserAccount> findByIdAndDeviceHash(String id, String deviceHash);

  @Modifying
  @Query("delete from BrowserAccount a where a.user.userId = :userId")
  int deleteByUserId(@Param("userId") String userId);
}
