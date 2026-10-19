# Avance SDK-04: ejemplos y pruebas de consumo independientes

Fecha: **19 de octubre de 2026**. Estado: **SDK-04 completada**.

## Entrega

- **auth-rs-lib 0.2.0** publicada en Maven Central (#9; el propietario publicó la release). Incluye SDK-01
  a SDK-03. main pasa a 0.2.1-SNAPSHOT (#10).
- **auth-e2e #18**: la API de ejemplo usa solo la biblioteca (`bearer.mode: INTROSPECTION`,
  `application: DEMO`, `BearerAuthenticationManager`), en un proceso aparte del OP; se retira su
  introspector propio. La matriz fija `auth-rs-lib: 0.2.0`.
- El e2e cubre de extremo a extremo: sin token o con uno inventado, 401; con el rol de la política, 200;
  sin el rol, 403; con el token revocado, 401 (sin caché de introspección, la revocación es inmediata).

## Pendiente

- Un consumidor en modo `JWT` necesita en el seed de e2e una aplicación que emita access tokens JWT.
- Las caídas del OP están cubiertas por pruebas unitarias de la biblioteca, todavía no en e2e.
- auth-rs-lib es privado: auth-e2e solo puede probar versiones publicadas en Maven Central.
