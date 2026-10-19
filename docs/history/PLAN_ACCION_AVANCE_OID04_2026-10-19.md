# Avance OID-04: revalidar el perfil de la entrega final (19-10-2026)

## Qué se ha hecho

- Nuevo workflow `.github/workflows/conformance.yml` (auth-server #31). Ejecuta en los runners propios:
  - `official`: la suite oficial OpenID fijada (revisión `bc86742`), Basic OP + Config OP, con tokens OPAQUE y JWT
    (`scripts/verify_oidc_official.sh`).
  - `interop`: los relying parties independientes Node y Python con ambos formatos
    (`scripts/verify_oidc_interop.sh`).
- Se lanza en PR que toquen la suite, los lunes y a mano. Guarda la proyección segura
  (`oidc-official.json`, `oidc-interop.json`) como artefacto 90 días. Los registros privados no se publican.
- Ajustes del arnés (el servidor no cambia):
  - la suite se compila con JDK 21 (con JDK 25 su `-Werror` rompe);
  - MongoDB se alcanza en el host Docker del runner;
  - los logins se espacian 6,5 s para respetar el límite de 10 por minuto y cuenta añadido en SEC-01;
  - el log de CI nombra la pantalla atascada y las condiciones fallidas.

## Resultado sobre el código actual (con BFF, MFA y SDK)

- `official` y `interop` en verde en el PR #31, junto con verify, postgresql, browser, image y e2e.
- Mismo perfil que OID-03: 36 módulos aplicables por formato. Los `REVIEW` (capturas de login y redirect)
  siguen pendientes de revisión humana y los `WARNING` son los ya conocidos.
- En una ejecución intermedia, `oidcc-server` con JWT falló una vez y pasó en la siguiente. Si se repite,
  el log nombra ya la condición.

## Qué no cambia

- **No hay certificación OpenID.** Solo se declarará tras el procedimiento externo de la Foundation;
  el expediente queda a decisión del propietario.
- El resultado no verifica una cadena TLS pública (certificados efímeros del laboratorio).
