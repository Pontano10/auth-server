# Avance BFF-04: logout, callbacks y carreras del portal

Fecha: **19 de octubre de 2026**. Estado: **BFF-04 completada**.

## Entrega

- **auth-server #26**: el callback del BFF lee `preferred_username` y `name` de UserInfo (solo
  para el mismo `sub`, con el ID token como respaldo); el portal muestra el nombre real.
- **auth-server #27**: un refresh en curso cuando la sesión se cierra (logout del portal o
  back-channel) no la restaura y su refresh token rotado se revoca. Pruebas de esa carrera y de un
  reintento del OP (nuevo `jti`) sobre una sesión ya cerrada, que responde 200 sin tocar otras.
- **auth-e2e #16**: se retira el cliente público `portal-admin-spa`; la prueba de login del
  portal exige el BFF y el nombre real en la sesión. Matriz: auth-server e0684eb y portal-admin 31dbe39.

Ya cubierto antes (BFF-02, #21 a #23): CSRF y mismo origen en escrituras y logout, callbacks
manipulados (state, nonce, iss, aud, azp, exp, transacción de un solo uso), fijación de sesión,
refresh single-flight, refresh rechazado, fallo del OP, logout con `id_token_hint` solo hacia el
end-session (nunca registrado ni usado como bearer) y back-channel por `sid` o `sub` con caché de `jti`.

## Pendiente

- El back-channel real no se prueba en auth-e2e: el OP solo entrega a destinos HTTPS
  configurados (`oidc.backchannel.destinations`) y el stack e2e es HTTP. Queda cubierto por las
  pruebas de auth-server; validarlo con TLS es parte de staging (OPS).
