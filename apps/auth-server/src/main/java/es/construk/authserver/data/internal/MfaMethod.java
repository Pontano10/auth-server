package es.construk.authserver.data.internal;

public enum MfaMethod {
  NONE,
  EMAIL_CODE,
  COORDINATE_CARD,
  TOTP,
  WEBAUTHN,
}
