package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AuthLoginEvent;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AuthLoginEventRepository extends JpaRepository<AuthLoginEvent, Long> {

    /** Failed attempts of one kind for a person since a point in time (risk signal). */
    long countByUserIdAndKindAndSuccessFalseAndCreatedAtAfter(
            String userId, es.construk.authserver.jpa.entity.AuthEventKind kind, java.time.Instant since);

    /** INSERT nativo rápido (evita materializar entidad). */
    @Modifying
    @Query(value = """
        INSERT INTO oidc_auth_login_event
            (user_id, client_id, kind, success, reason, ip_hash, ua_hash, ip_address, user_agent, created_at)
        VALUES
            (:userId, :clientId, :kind, :success, :reason, :ipHash, :uaHash, :ipAddress, :userAgent, CURRENT_TIMESTAMP)
        """, nativeQuery = true)
    int insertNative(@Param("userId") String userId,
                     @Param("clientId") String clientId,
                     @Param("kind") String kind,          // "PASSWORD" | "MFA" | "RESEND" | "UNLOCK"
                     @Param("success") boolean success,
                     @Param("reason") String reason,
                     @Param("ipHash") byte[] ipHash,
                     @Param("uaHash") byte[] uaHash,
                     @Param("ipAddress") String ipAddress,
                     @Param("userAgent") String userAgent);
}
