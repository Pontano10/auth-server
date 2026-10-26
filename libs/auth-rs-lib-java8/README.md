# Integración de Auth Server para Java 8

Estado: propuesta en borrador. Compatibilidad funcional verificada; publicación bloqueada por avisos de seguridad en dependencias legacy.

| Consumidor | Artefacto | Java mínimo | Integración |
| --- | --- | --- | --- |
| Aplicación moderna | `es.construk.security:auth-rs-lib` | 21 | Spring Boot 4 / Security 7 / Jakarta |
| Aplicación anterior | `es.construk.security:auth-rs-lib-java8` | 8 | Spring Boot 2 / Security 5 / javax.servlet |
| Servidor de identidad | `apps/auth-server` | 25 | Sin cambios por este módulo |

Elegir **un solo artefacto** por aplicación: ambos implementan el paquete `es.construk.auth.rs` y no deben coexistir en el classpath. El módulo nuevo no depende del artefacto moderno ni de sus clases Java 21. Los valores inmutables usan clases con los mismos accesores de los records modernos; no se conserva la reflexión de records.

## Verificación reproducible

Desde la raíz del repositorio, con `JAVA_HOME` apuntando a un JDK 8:

```powershell
.\mvnw.cmd -f libs/auth-rs-lib-java8/pom.xml -B -ntp clean verify
```

Repetir con JDK 25 verifica `--release 8`. Se ejecutan las 48 pruebas del contrato moderno adaptadas al lenguaje Java 8: JWT (firma, tipo, issuer, audiencia y expiración), introspección, roles por aplicación, caché, revocación, políticas por ruta, denegación y HTTP sin redirecciones. No requieren un servidor externo. La integración de rutas usa `AntPathRequestMatcher` de Spring Security 5; los patrones específicos de PathPattern de Security 7 no constituyen un contrato de compatibilidad. Verificar las rutas de cada consumidor al migrar.

La configuración y los tres pasos de autorización se describen en [el contrato moderno](../auth-rs-lib/docs/INTEGRATION_CONTRACT.md). La aplicación conserva la responsabilidad de autorizar la propiedad de cada recurso. `NONE` exige autenticación configurada por la aplicación.

## Bloqueo de seguridad

La consulta OSV del 26-10-2026 encontró 28 coincidencias en 37 coordenadas públicas, incluidas dependencias Spring 5.3.39, Security 5.8.16, Boot 2.7.18 y Jackson 2.21.4. Son coincidencias de versiones; no equivalen a 28 vulnerabilidades explotables en esta configuración. El informe íntegro está en [DEPENDENCY_ADVISORIES.json](DEPENDENCY_ADVISORIES.json).

No publicar ni instalar este módulo en producción sin resolver y volver a auditar estas dependencias. Las alternativas a evaluar son obtener versiones mantenidas compatibles con Java 8 o separar un núcleo Java 8 independiente de Spring y un adaptador suministrado por el consumidor. No se han ocultado ni suprimido avisos. La CI ejecuta el análisis y falla mientras queden coincidencias.

## Mantenimiento

Las suites del módulo moderno se han portado para comprobar las mismas decisiones. Cualquier cambio en validación, caché o políticas exige actualizar y probar ambos módulos. Este PR no publica versiones en Maven Central ni modifica el runtime del servidor o del consumidor de ejemplo.
