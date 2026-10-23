package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.User;
import java.util.Optional;

/** The persistent subject gate shared by issuance, account changes and revocation. */
public interface UserSecurityLock {
  Optional<User> findByUserIdForUpdate(String userId);
}
