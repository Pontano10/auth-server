# Propuesta: proyecto aparte de suite de integración (SDK-01)

Decisión de Cons (5-11-2026): validar el SDK y los flujos de inicio de sesión con un **proyecto independiente** del monorepo, no con ejemplos dentro de él. Esto es una propuesta de diseño; no existe todavía código.

## Objetivo

Demostrar, desde aplicaciones consumidoras reales y separadas, que Auth Server funciona para cada lenguaje y cada forma de iniciar sesión, y detectar roturas de compatibilidad antes de publicar una versión.

## Estructura propuesta (repositorio nuevo, privado como el resto)

- `consumers/java-spring/` y `consumers/java8/`: aplicaciones mínimas que dependen de `auth-rs-lib` y `auth-rs-lib-java8` como artefactos publicados (candidata o snapshot), no por ruta de fuente.
- `consumers/node-ts/`, `consumers/python/` y los siguientes lenguajes: cada uno con su cliente OIDC/validación de tokens. Cuando haya demanda real se crearán `libs/` equivalentes a `auth-rs-lib` (npm, PyPI…) dentro del monorepo y esta suite las consumirá igual.
- `scenarios/`: casos de prueba independientes del lenguaje; cada consumidor expone el mismo contrato HTTP mínimo para que un único conjunto de escenarios los recorra todos.
- `matrix.md`: combinaciones verificadas (lenguaje, versión de runtime, framework, versión de Auth Server), separadas de las previstas.

## Escenarios de inicio de sesión

Contraseña sola; contraseña + código por correo; TOTP; tarjeta de coordenadas; passkey como segundo factor y passkey sola (sin contraseña); código de un solo uso por pantalla; enlace por correo; códigos de respaldo; recuperación de contraseña y de factores; step-up; invitación. Cada variante nueva que se implemente en el servidor añade un escenario como condición de su cierre.

Para cada flujo: Code + PKCE, renovación, logout (incluido back-channel), caducidad, revocación, introspección, audiencias/scopes y rechazo de tokens manipulados.

## Ejecución

Contra el staging de pruebas con datos ficticios y credenciales de la suite guardadas como secretos del repositorio (nunca en Git). Se ejecuta en cada candidata, semanalmente y bajo demanda. Passkeys con autenticador virtual del navegador; correo con un buzón de pruebas.

## Primer incremento sugerido

1. Esqueleto del repositorio y escenarios de contraseña + código por correo con el consumidor Spring.
2. Añadir Java 8 y el cliente Node/TypeScript.
3. MFA, passkeys y enlace; después Python y el resto.
