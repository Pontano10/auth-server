package es.construk.authserver.data.response;

import es.construk.authserver.data.RecordCopies;
import java.util.List;

/**
 * Seguridad de sesión de un nivel con sus valores efectivos (cliente, si no aplicación, si no
 * global), el nivel L0 a L3 estimado y qué cambiar para subir al siguiente. Tres capas: inicio
 * único (max/idle), sesión de la aplicación o token de refresco (appMax/appIdle; 0 = igual que el
 * inicio único) y token de acceso (access; el token de identidad dura lo mismo). {@code profile}
 * es el perfil que coincide con los valores efectivos, o CUSTOM.
 */
public record SessionSecurityResponse(
    String scope,
    Integer ownMaxSeconds,
    Integer ownIdleSeconds,
    int effectiveMaxSeconds,
    String maxSource,
    int enforcedMaxSeconds,
    int effectiveIdleSeconds,
    String idleSource,
    String level,
    String nextLevel,
    List<String> improvements,
    List<String> warnings,
    Integer ownAppMaxSeconds,
    Integer ownAppIdleSeconds,
    Integer ownAccessSeconds,
    int appMaxSetting,
    String appMaxSource,
    int effectiveAppMaxSeconds,
    int appIdleSetting,
    String appIdleSource,
    int effectiveAppIdleSeconds,
    int effectiveAccessSeconds,
    String accessSource,
    int enforcedAccessSeconds,
    String profile,
    String ownProfile,
    boolean legacyTokenLifetimes,
    boolean machine) {
  public SessionSecurityResponse {
    improvements = RecordCopies.immutableList(improvements);
    warnings = RecordCopies.immutableList(warnings);
  }
}
