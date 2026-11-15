package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.ClientAttribute;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface ClientAttributeRepository extends JpaRepository<ClientAttribute, Long> {
  @Query(
      "select ca from ClientAttribute ca join fetch ca.def d join fetch d.app a"
          + " where ca.clientId = :clientId and a.code = :appCode")
  List<ClientAttribute> findForClientAndApp(String clientId, String appCode);

  Optional<ClientAttribute> findByClientIdAndDef_Id(String clientId, Long defId);

  @Modifying
  @Query("delete from ClientAttribute ca where ca.def.id = :defId")
  void deleteByDefId(Long defId);

  @Modifying
  @Query("delete from ClientAttribute ca where ca.clientId = :clientId")
  void deleteByClientId(String clientId);
}
