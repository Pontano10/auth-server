package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AuthSuccessLogin;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AuthSuccessLoginRepository extends JpaRepository<AuthSuccessLogin, Long> {

    boolean existsByUserId(String userId);

    boolean existsByUserIdAndUaHash(String userId, byte[] uaHash);

    boolean existsByUserIdAndIpHash(String userId, byte[] ipHash);

    /** INSERT nativo rápido (columna "at" entre comillas dobles, identificador estándar de SQL). */
    @Modifying
    @Query(value = """
        INSERT INTO oidc_auth_success_login
            (user_id, client_id, ip_hash, ua_hash, device_id_hash, imei_hash, app_version, ip_address, user_agent, sid, "at")
        VALUES
            (:userId, :clientId, :ipHash, :uaHash, :deviceIdHash, :imeiHash, :appVersion, :ipAddress, :userAgent, :sid, CURRENT_TIMESTAMP)
        """, nativeQuery = true)
    int insertNative(@Param("userId") String userId,
                     @Param("clientId") String clientId,
                     @Param("ipHash") byte[] ipHash,
                     @Param("uaHash") byte[] uaHash,
                     @Param("deviceIdHash") byte[] deviceIdHash,
                     @Param("imeiHash") byte[] imeiHash,
                     @Param("appVersion") String appVersion,
                     @Param("ipAddress") String ipAddress,
                     @Param("userAgent") String userAgent,
                     @Param("sid") String sid);
}
