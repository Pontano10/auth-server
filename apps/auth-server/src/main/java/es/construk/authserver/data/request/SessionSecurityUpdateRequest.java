package es.construk.authserver.data.request;

/** Segundos de sesión de un nivel; null deja el valor heredado del nivel superior. */
public record SessionSecurityUpdateRequest(Integer maxSeconds, Integer idleSeconds) {}
