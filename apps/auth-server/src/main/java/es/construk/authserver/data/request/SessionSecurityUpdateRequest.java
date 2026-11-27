package es.construk.authserver.data.request;

/**
 * Ajuste de sesión de un nivel. Con {@code profile} (HIGH_SECURITY, BALANCED, REMEMBER_ME,
 * MOBILE_APP) los cinco valores salen del perfil y se ignoran los demás campos; sin él, cada valor
 * en segundos y null hereda del nivel superior. En la sesión de la aplicación, 0 significa «igual
 * que el inicio único».
 */
public record SessionSecurityUpdateRequest(
    Integer maxSeconds,
    Integer idleSeconds,
    Integer appMaxSeconds,
    Integer appIdleSeconds,
    Integer accessSeconds,
    String profile) {

  /** Solo el inicio único, como antes de los perfiles: el resto se hereda. */
  public SessionSecurityUpdateRequest(Integer maxSeconds, Integer idleSeconds) {
    this(maxSeconds, idleSeconds, null, null, null, null);
  }
}
