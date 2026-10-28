package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AttributeDef;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AttributeDefRepository extends JpaRepository<AttributeDef, Long> {
  List<AttributeDef> findByApp_CodeOrderByKey(String appCode);

  Optional<AttributeDef> findByIdAndApp_Code(Long id, String appCode);

  boolean existsByApp_CodeAndKey(String appCode, String key);

  long countByApp_Code(String appCode);
}
