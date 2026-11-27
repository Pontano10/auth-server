package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.PasskeyCredential;
import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PasskeyCredentialRepository extends JpaRepository<PasskeyCredential, String> {
  List<PasskeyCredential> findByUserIdAndRpIdAndRevokedAtIsNullOrderByCreatedAt(
      String userId, String rpId);

  List<PasskeyCredential> findByUserIdAndRevokedAtIsNull(String userId);

  Optional<PasskeyCredential> findByCredentialHash(String hash);
}
