# Avance OID-01: perfil oficial y laboratorio de conformidad

Fecha: **15 de octubre de 2026**. Estado: **OID-01 completada en su alcance de preparación; suite oficial sin ejecutar**.

Se prepara `construk-code-v1` para los objetivos **Basic OP y Config OP**, según el [ADR 0007](../adr/0007-preparacion-conformidad-oidc.md). La [guía reproducible](../OIDC_CONFORMANCE.md) describe los comandos, archivos privados y condiciones para ejecutar posteriormente la suite oficial. Las [evidencias de este incremento](../audit/identity-action-oid01-results-2026-10-15.json) separan preparación, regresiones propias y ejecución oficial.

## Entrega

- Configuración versionada con los nombres reales de los dos planes oficiales, variantes de Discovery/registro estático y plantilla con tres clientes confidenciales. Un cuarto cliente público verifica PKCE S256.
- Suite fijada a `bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9`, del repositorio de OpenID Foundation. Verificados los hashes de 41 fuentes; inventario de 38 módulos Basic y uno Config, antes del filtrado de variantes.
- Catálogo de 23 grupos de requisitos que cubre los 39 módulos una sola vez. Diferencia requisitos, capacidades anunciadas, opcionales y ampliaciones del producto. Conserva razones de inaplicabilidad y no transforma pruebas omitidas en aprobadas.
- Laboratorio HTTPS reproducible en loopback: H2 efímera, correo simulado, claves RS256 y credenciales aleatorias por ejecución. El bootstrap solo está en el classpath de pruebas y no se empaqueta en el JAR del servidor.
- Generación confinada a directorios nuevos de `.tmp/`, sin sobrescribir credenciales ni modificar el almacén de certificados del sistema. Certificados de dos días, confianza explícita y salidas públicas sin secretos.
- Aceptación del laboratorio en Chromium con un receptor HTTPS real de callbacks y `oauth4webapi` 3.8.8 para comprobar los ID tokens. Se prueban OPAQUE y JWT en procesos aislados, secuencialmente.
- Seis regresiones Java nuevas: combinación basic/post con/sin nonce, soporte mínimo de hints y transporte opcional de UserInfo. Siete pruebas nuevas del preparador y una del inventario de evidencias.
- El runner coordinado incorpora `oidc-profile-catalogue`, que valida preparación y no conformidad oficial. Su ejecución completa con todas las opciones tendrá 26 controles. El inventario de fuentes incluye ahora `config/` para detectar cambios de perfil/plantilla/lock.

## Validación de este incremento

| Control | Resultado actual |
| --- | --- |
| `mvn clean verify` | **346 pruebas**, 0 fallos, errores u omisiones |
| JaCoCo | **95,157% líneas / 90,359% ramas**; gates 90/90 aprobados, sin nuevas exclusiones |
| Pruebas Python | **15 aprobadas**, incluidas las ocho nuevas de este incremento |
| Smoke HTTPS OPAQUE | **10 comprobaciones aprobadas** |
| Smoke HTTPS JWT | **10 comprobaciones aprobadas** |
| Catálogo y fuentes oficiales | 2 planes, 39 módulos, 23 grupos, 41 hashes coincidentes |
| Gitleaks | Escaneo completo del directorio sin hallazgos, con la configuración existente |
| Sintaxis de scripts | Python, PowerShell y Node verificadas |
| Suite oficial / certificación | **No ejecutada / no solicitada** |

Los resultados proceden de `.tmp/oid01-clean-verify.log`, `.tmp/oid01-python-tests.log`, los dos directorios `.tmp/oid01-lab-*` y el reporte de Gitleaks bajo `target/security/`. El clean verify recreó los informes Java y de cobertura; no se reutilizaron contadores de un build anterior.

Los primeros intentos del laboratorio detectaron una configuración incompleta de orígenes de callback y un receptor simulado que no recibía la cadena de redirects posterior al formulario. Se corrigieron en la fixture: origen de la suite declarado explícitamente y receptor HTTPS local real. No se relajaron CSP, CSRF, PKCE ni límites del producto para aprobar. Los hashes de fuentes se representan en campos separados de sus rutas para evitar confundirlos con credenciales en el escáner; no se añadieron excepciones a Gitleaks.

## Lectura del estándar y puntos siguientes

La preparación confirma que no es necesario habilitar implicit, hybrid, registro dinámico ni ID tokens sin firma para el objetivo inicial. El módulo de firma por defecto y el de token sin firma son inaplicables con la variante estática; la verificación independiente de firma permanece en el recorrido normal.

El token en el cuerpo de UserInfo es opcional. El transporte por cabecera funciona y el cuerpo se rechaza con 401. El plan oficial admite un aviso para ese caso; no se presenta como un incumplimiento obligatorio.

La revisión estática identifica una mejora pendiente de OID-03: el reuso de código devuelve `invalid_grant`, pero no revoca los tokens que emitió ese código. El módulo oficial con espera de 30 s comprueba esa recomendación. Todavía no se ha ejecutado ese módulo ni se atribuye a la Foundation un resultado calculado localmente.

## Estado del plan y límites

El backlog queda con **9 tareas completadas, 1 en curso y 39 pendientes**. **BAS-03** sigue en curso por la ejecución del pipeline en la forja real; **G1 permanece abierta**. La siguiente implementación es **OID-02**, interoperabilidad completa con RPs y resource servers independientes. OID-03 conserva la ejecución oficial y sus correcciones; OID-04 revalidará la entrega final.

OID-01 entrega la configuración y el issuer/clientes de preparación local aislados. No despliega staging público ni establece conectividad con la suite alojada por la Foundation; ese entorno sigue en OPS-01. No hubo CI remota, suite oficial, certificación, despliegue público, correo real ni cambios en bases no efímeras. MariaDB, biblioteca, portal, SAST y dependencias conservan sus evidencias anteriores: no se han repetido en este incremento, que cambia herramientas y fixtures de pruebas, no el código productivo ni las dependencias.
