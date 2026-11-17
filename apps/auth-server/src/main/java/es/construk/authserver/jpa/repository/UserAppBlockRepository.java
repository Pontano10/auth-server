package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserAppBlock;
import es.construk.authserver.jpa.entity.UserAppKey;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserAppBlockRepository extends JpaRepository<UserAppBlock, UserAppKey> {}
