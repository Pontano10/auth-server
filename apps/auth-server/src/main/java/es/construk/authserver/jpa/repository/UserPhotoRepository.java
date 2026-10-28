package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.UserPhoto;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserPhotoRepository extends JpaRepository<UserPhoto, String> {}
