# Integración de Auth Server para Java 8

Estado: compatibilidad funcional verificada (48 pruebas en JDK 8 y JDK 25 con `--release 8`) y dependencias propias auditadas sin avisos. Pendiente de la primera publicación, que decide el propietario.

| Consumidor | Artefacto | Java mínimo | Integración |
| --- | --- | --- | --- |
| Aplicación moderna | `es.construk.security:auth-rs-lib` | 21 | Spring Boot 4 / Security 7 / Jakarta |
| Aplicación anterior | `es.construk.security:auth-rs-lib-java8` | 8 | Spring Boot 2 / Security 5 / javax.servlet |
| Servidor de identidad | `apps/auth-server` | 25 | Sin cambios por este módulo |

Elegir **un solo artefacto** por aplicación: ambos implementan el paquete `es.construk.auth.rs` y no deben coexistir en el classpath. El módulo nuevo no depende del artefacto moderno ni de sus clases Java 21. Los valores inmutables usan clases con los mismos accesores de los records modernos; no se conserva la reflexión de records.

Los tokens ligados con DPoP (claim `cnf`, cliente con «Exigir DPoP» en Auth Server) se rechazan: este módulo no comprueba pruebas DPoP. Un cliente cuyos tokens deban usarse aquí no debe exigir DPoP.

## Verificación reproducible

Desde la raíz del repositorio, con `JAVA_HOME` apuntando a un JDK 8:

```powershell
.\mvnw.cmd -f libs/auth-rs-lib-java8/pom.xml -B -ntp clean verify
```

Repetir con JDK 25 verifica `--release 8`. Se ejecutan las 48 pruebas del contrato moderno adaptadas al lenguaje Java 8: JWT (firma, tipo, issuer, audiencia y expiración), introspección, roles por aplicación, caché, revocación, políticas por ruta, denegación y HTTP sin redirecciones. No requieren un servidor externo. La integración de rutas usa `AntPathRequestMatcher` de Spring Security 5; los patrones específicos de PathPattern de Security 7 no constituyen un contrato de compatibilidad. Verificar las rutas de cada consumidor al migrar.

La configuración y los tres pasos de autorización se describen en [el contrato moderno](../auth-rs-lib/docs/INTEGRATION_CONTRACT.md). La aplicación conserva la responsabilidad de autorizar la propiedad de cada recurso. `NONE` exige autenticación configurada por la aplicación.

## Seguridad de dependencias

El artefacto solo incorpora en tiempo de ejecución `nimbus-jose-jwt`, `jackson-databind` y `slf4j-api` (todos con bytecode Java 8 o inferior). Spring Boot, Spring Security, Spring Web y la API de servlet son dependencias `provided`: las aporta la aplicación consumidora, que ya usa su propia pila Spring 5. Así la librería no fija ni arrastra versiones de Spring con avisos conocidos.

Verify audita en cada PR (job `sdk-java8`, JDK 25) el árbol `dependency:tree -Dscope=runtime` contra OSV y falla si hay coincidencias; sin supresiones. El informe queda como artefacto del run (`osv.json`).

Limitación que no se puede resolver desde esta librería: Spring Framework 5.3, Spring Security 5.8 y Spring Boot 2.7 están fuera de mantenimiento de código abierto. Los avisos publicados contra esas líneas solo se corrigen en Spring 6 / Security 6 (Java 17 o superior) o con soporte comercial. Una aplicación Java 8 que siga en Spring 5 hereda esos avisos con o sin esta librería; debe auditarlos en su propio proyecto y planificar la migración a Java 17 o superior y al artefacto moderno `auth-rs-lib`.

Versiones mínimas que debe aportar el consumidor: Spring Boot 2.7.x, Spring Security 5.8.x y `javax.servlet-api` 4.0. Si su gestión de dependencias fija otra versión de `nimbus-jose-jwt` o de Jackson, debe ser igual o superior a las del `pom.xml` de este módulo.

## Mantenimiento

Las suites del módulo moderno se han portado para comprobar las mismas decisiones. Cualquier cambio en validación, caché o políticas exige actualizar y probar ambos módulos. Este módulo no se publica en Maven Central todavía ni modifica el runtime del servidor o del consumidor de ejemplo.
