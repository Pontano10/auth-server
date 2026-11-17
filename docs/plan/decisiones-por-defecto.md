# Decisiones por defecto

Dudas que la IA resolvió con la **opción más segura y compatible** para no detener el trabajo (CLAUDE.md §8.2). Cons las confirma o las cambia con una frase; mientras tanto la opción aplicada vale. Las decisiones que solo Cons puede tomar siguen en [la hoja de ruta](../HOJA_DE_RUTA.md).

Tipos: **S** seguridad/privacidad · **P** producto · **T** técnica u operativa · **C** contradicción entre documentos.

| # | Tipo | Fecha | Duda | Opción aplicada | Origen (tarea/PR) | Decisión de Cons |
|---|---|---|---|---|---|---|
| DA-01 | C | 17-11-2026 | Nivel ASVS objetivo: L2 en la hoja y L3 en el programa de seguridad | No se declara ninguno; el portal calcula el nivel desde los ajustes (P1.4) | Adopción del método | |
| DA-02 | P | 17-11-2026 | STARGOLD da por hecho que el claim `acr` existe; no se emite ni se lee `acr_values` | Se añade como cambio aditivo en P2.16: valores propios y documentados, derivados de los factores realmente completados (contraseña; contraseña + código por correo; contraseña + TOTP o passkey). No se usan nombres que sugieran certificación ni equivalencia con L1–L3 | Entrada STARGOLD AS-4 | |
| DA-03 | S | 17-11-2026 | STARGOLD pide cliente *first-party* sin pantalla de consentimiento (DP-29) | Variante compatible, **sin implementar hasta que Cons confirme**: marca por cliente, apagada por defecto; solo la fija el superadministrador global con confirmación reforzada y queda auditada; solo clientes confidenciales de la propia instalación, nunca los de registro dinámico; se sigue guardando el consentimiento implícito para trazabilidad y RGPD; `prompt=consent` sigue mostrando la pantalla | Entrada STARGOLD AS-5 | |
| DA-04 | S | 17-11-2026 | STARGOLD pide una lista permitida de Back-Channel Logout para desarrollo (DP-30: `host.docker.internal` rechazado) | No se crea ninguna excepción: se mantiene HTTPS e IP numérica autorizada por origen en `oidc.backchannel.destinations`, que ya admite IP privada o loopback si el operador la autoriza. Se documenta un ejemplo de desarrollo; no se resuelve DNS ni se admite HTTP | Entrada STARGOLD AS-5 | |
| DA-05 | P | 17-11-2026 | STARGOLD pide roles `platform-admin` y `platform-support` «con MFA obligatorio»; aquí el MFA se exige por cliente, aplicación o global, no por rol | No se añade un nivel «rol» a la precedencia (decisión firme cliente > aplicación > global). El backoffice usa un cliente propio con MFA obligatorio | Entrada STARGOLD AS-5 | |
| DA-06 | S | 17-11-2026 | Valores de partida del registro abierto (P2.13) | Apagado por defecto y activable solo por aplicación; respuesta idéntica exista o no la cuenta; la cuenta no puede iniciar sesión hasta verificar el correo; límites por IP y por correo en BD con `429` y `Retry-After`; sin proveedor anti-bots incluido (solo el punto de extensión); se guarda versión y fecha de los términos aceptados. Las cifras se fijan en la propuesta de diseño | Entrada STARGOLD AS-1 | |
| DA-07 | T | 17-11-2026 | El fichero de origen `../stargold/…` no existe en el VPS (el repo hermano no está clonado) | Se leyó de `construk/stargold` en GitHub, commit `cf6161c`, solo lectura y sin clonar | `/atender-entrada stargold` | |

<!-- Añade filas al final con el siguiente DA-nn. No borres las resueltas: marca la decisión de Cons. -->
