package es.construk.authserver.data.internal;

/** INHERIT is valid on applications and clients, never as the global default. */
public enum AccessTokenFormat {
  INHERIT,
  OPAQUE,
  JWT
}
