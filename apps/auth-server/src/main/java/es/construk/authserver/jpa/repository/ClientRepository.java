package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.data.internal.SubjectType;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ClientRepository extends JpaRepository<Client, String> {
  Client findByClientId(String clientId);

  @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
  @org.springframework.data.jpa.repository.Query("select c from Client c where c.clientId = :clientId")
  java.util.Optional<Client> findByClientIdForUpdate(
      @org.springframework.data.repository.query.Param("clientId") String clientId);

  boolean existsBySubjectType(SubjectType subjectType);

  List<Client> findAllBySubjectType(SubjectType subjectType);

  /** Longest lifetime any client gives to a signed token, in seconds (0 without clients). */
  @org.springframework.data.jpa.repository.Query(
      "select coalesce(max(case when c.idTokenTtl > c.accessTokenTtl then c.idTokenTtl"
          + " else c.accessTokenTtl end), 0) from Client c")
  long maxSignedTokenLifetimeSeconds();

  List<Client> findByApp_Code(String appCode);

  @org.springframework.data.jpa.repository.Query(
      "select u.uri from ClientPostLogoutRedirectUri u where u.client.clientId = :clientId")
  List<String> findPostLogoutRedirectUris(
      @org.springframework.data.repository.query.Param("clientId") String clientId);

  @org.springframework.data.jpa.repository.Query(
      "select distinct u.uri from ClientPostLogoutRedirectUri u where u.client.app.code = :appCode")
  List<String> findAppPostLogoutRedirectUris(
      @org.springframework.data.repository.query.Param("appCode") String appCode);
}
