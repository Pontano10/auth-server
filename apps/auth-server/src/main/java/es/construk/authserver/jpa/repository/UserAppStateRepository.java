package es.construk.authserver.jpa.repository;

import es.construk.authserver.data.response.UserAppStateResponse;
import es.construk.authserver.jpa.entity.UserAppKey;
import es.construk.authserver.jpa.entity.UserAppState;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserAppStateRepository extends JpaRepository<UserAppState, UserAppKey> {

  @org.springframework.data.jpa.repository.Modifying(flushAutomatically = true)
  @Query("update UserAppState s set s.pwdAttempts=0, s.lockPwdUntil=null where s.id.userId=:userId")
  int clearPasswordFailures(String userId);

  @org.springframework.data.jpa.repository.Modifying(flushAutomatically = true, clearAutomatically = true)
  @Query(
      "update UserAppState s set s.pwdAttempts=0, s.mfaAttempts=0, s.lockPwdUntil=null,"
          + " s.lockMfaUntil=null where s.id.userId=:userId")
  int clearAllFailures(String userId);

  @Query(
      """
      select new es.construk.authserver.data.response.UserAppStateResponse(
          app.code,
          st.lastSuccessAt,
          st.pwdAttempts,
          st.mfaAttempts,
          st.lockPwdUntil,
          st.lockMfaUntil
      )
      from UserAppState st
      join App app on app.id = st.id.appId
      where st.id.userId = :userId
      order by app.code
      """)
  List<UserAppStateResponse> findByUserIdWithAppCode(@Param("userId") String userId);

  /** Accounts with a recorded sign-in state in an application (P2.25-B: who uses it). */
  @Query(
      """
      select st.id.userId
      from UserAppState st
      join App app on app.id = st.id.appId
      where app.code = :appCode
      """)
  List<String> findUserIdsByAppCode(@Param("appCode") String appCode);
}
