package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserTotp;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserTotpRepository extends JpaRepository<UserTotp, String> {}
