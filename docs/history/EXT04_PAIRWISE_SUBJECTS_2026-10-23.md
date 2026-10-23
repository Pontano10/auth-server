# EXT-04: subjects pairwise por sector

Fecha: **23 de octubre de 2026**, Europe/Madrid. Estado: **integrado**.

EXT-04 permite elegir `public` o `pairwise` por cliente. El `sub` pairwise se deriva con HMAC-SHA-256 y un secreto del servidor de al menos 32 bytes; se persiste el mapeo por usuario y sector para conservarlo ante rotaciones de clave y mantener tombstones tras borrar usuarios. Clientes con el mismo sector comparten el identificador pairwise; sectores distintos no pueden correlacionarse por el `sub`.

La configuración valida `sector_identifier_uri` conforme a OIDC y comprueba que el documento HTTPS incluya exactamente los `redirect_uri` registrados. El fetcher limita tamaño y tiempo, rechaza redirecciones y codificación, valida DNS público y fija las direcciones resueltas para la conexión. La política de subject queda congelada cuando ya se emitió un identificador. Discovery solo anuncia `pairwise` si hay secreto configurado.

ID token, access token, UserInfo, introspección, refresh, logout y APIs propias resuelven el mismo subject. Se añadió la tabla `oidc_pairwise_subject`, su migración y el soporte administrativo en auth-server y portal-admin. La interfaz permite seleccionar el tipo de subject y configurar el URI de sector; el backend conserva el valor canónico.

## Verificación

- auth-server: `mvnw clean verify` con JDK 25; **903 tests, 0 fallos, 0 errores y 5 omitidos**. JaCoCo: **95,29 % de líneas y 90,01 % de ramas**, por encima del mínimo del 90 %.
- portal-admin: typecheck, ESLint, 75 tests unitarios, build de producción y auditoría npm sin vulnerabilidades; Playwright, 17 pasaron y 6 se omitieron por requerir servidor.
- PRs: [auth-server #52](https://github.com/construk/auth-server/pull/52) y [portal-admin #18](https://github.com/construk/portal-admin/pull/18). Se fusionaron tras pasar los checks requeridos de CI; los checks detallados permanecen enlazados en cada PR.
- No se desplegó staging ni producción y no se publicó una release. CI pudo crear las imágenes privadas de PR previstas por el workflow.

El control de direcciones sigue siendo una política defensiva local para evitar SSRF; no modifica el formato del protocolo. La implementación no equivale a certificación OIDC. EXT-05 continúa con Resource Indicators según RFC 8707.
