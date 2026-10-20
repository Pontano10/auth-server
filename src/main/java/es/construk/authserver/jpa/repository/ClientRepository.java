package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.Client;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ClientRepository extends JpaRepository<Client, String> {
  Client findByClientId(String clientId);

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
}
