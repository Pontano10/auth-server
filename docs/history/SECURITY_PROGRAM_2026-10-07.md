# Programa de seguridad y pruebas adversarias — baseline histórico

> Documento conservado como evidencia de la revisión del 7 de octubre de 2026. Sus versiones, hallazgos, cifras y pendientes describen ese estado histórico y han quedado superados. El estado vigente es [docs/security/SECURITY_PROGRAM.md](../security/SECURITY_PROGRAM.md) y el [dossier fechado](../security/ACCEPTANCE_DOSSIER_2026-10-22.md).

Fecha de referencia: 7 de octubre de 2026, Europe/Madrid. Alcance confirmado por el propietario: **auth-server, auth-rs-lib y portal-admin de e3-front**, incluyendo el código de autenticación compartido que consume el portal. Los demás portales no se han auditado funcionalmente. El lockfile npm y sus herramientas son comunes y sus parches requieren regresiones en los consumidores compartidos antes de release.

## Entrega y nivel exigido

La entrega combina revisión de caja blanca, reproducciones locales de defectos, mitigaciones con regresiones y un programa de verificación completo. El objetivo propuesto es **OWASP ASVS 5.0.0 nivel 3**, incluyendo sus requisitos de niveles inferiores. Es un objetivo de aceptación; el proyecto **todavía no está verificado conforme a L3**.

La matriz [asvs-controls.csv](../security/asvs-controls.csv) contiene los **345 identificadores y niveles del catálogo oficial**. No se han dado por aprobados requisitos completos porque una suite pase. Cada fila necesita aplicabilidad, responsable, evidencia y verificación; WebRTC solo aparece como no aplicable propuesto, sujeto a confirmar el inventario. Las familias asociadas son candidatos para diseñar las pruebas, no una correspondencia uno a uno certificada. Los nombres/descripciones normativos se consultan en el catálogo oficial fijado por versión y SHA-256 en [catalog-metadata.json](../security/catalog-metadata.json).

La matriz [test-matrix.csv](../security/test-matrix.csv) desarrolla **148 escenarios** para este sistema. Es un inventario planificado; los casos ejecutados se registran separadamente en [evidence-summary-2026-10-07.json](../security/evidence/evidence-summary-2026-10-07.json). Una prueba negativa debe demostrar también que no hubo mutación, emisión de credenciales ni exposición de datos, y conservar un caso positivo para detectar denegaciones indiscriminadas.

Bases del programa: [OWASP ASVS 5.0.0](https://owasp.org/projects/asvs), [WSTG 4.2](https://owasp.org/www-project-web-security-testing-guide/v42/), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) y [OpenID Connect Core, validación de ID token](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation). Los IDs ASVS se expresan con prefijo de versión. Los identificadores y niveles proceden de OWASP ASVS, publicado bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); los escenarios y el plan son específicos de este proyecto.

## Fronteras de confianza y activos

Flujo principal: navegador → proxy/TLS → sesión web → autorización/MFA/consentimiento → código PKCE → tokens → API administrativa. La biblioteca consulta políticas a un endpoint autenticado; cada resource server consumidor debe autenticar el bearer y verificar su audiencia. Las políticas de rutas no sustituyen el control de propiedad dentro de los servicios.

Activos prioritarios: credenciales y sesiones, tokens y códigos, identidades compartidas entre apps, roles y políticas GLOBAL, asignaciones de administradores, claves privadas y secreto de cifrado externo, auditoría, backups y artefactos de build. Fronteras: browser/servidor, sesión/bearer/Basic, apps distintas, app admin/superadmin, memoria/base de datos/gestor de secretos, proxy/nodo y dependencias/cadena de publicación.

Atacantes de prueba: anónimo, usuario propio, usuario de otra app, cliente público, cliente confidencial de otra app, administrador delegado y superadministrador limitado a fixtures. También se modelan una dependencia comprometida, un reverse proxy mal configurado y un token robado. El control administrativo debe resistir cambios de IDs incluso si la interfaz oculta la acción.

## Hallazgos y mitigaciones de esta ejecución

| ID | Riesgo observado | Evidencia | Mitigación local | Estado |
| --- | --- | --- | --- | --- |
| PT-01 | Medio: logout inducido mediante cancelación MFA GET | Test esperaba 405 y recibió 302; el controlador invalidaba la sesión | POST con CSRF y formulario actualizado | Corregido y probado |
| PT-02 | Medio: interpretación ambigua de parámetros OAuth repetidos | Dos grant_type recibieron HTTP 200 y tokens | Filtro temprano rechaza duplicados en authorize/token/introspect/revoke/logout | Corregido y probado |
| PT-03 | Alto: bearer del navegador dirigido a URLs ajenas a la API | Interceptor añadía Authorization a solicitudes arbitrarias | Resolver destino primero, comprobar origen/puerto/path y overrides antes de obtener token | Corregido; 11 regresiones |
| PT-04 | Medio: aceptar claims OIDC sin verificar firma/nonce/issuer/audience | AuthService decodificaba y guardaba ID token sin validar; el nonce se almacenaba sin comprobar | jose, JWKS del issuer configurado, algoritmos explícitos, claims y at_hash; validar antes de persistir/restaurar | Corregido; 13 pruebas criptográficas y 4 de callback |
| PT-05 | Medio: políticas de autorización obtenidas siguiendo redirecciones | Servidor local 302 devolvió una política alternativa con grants; regresión fallaba | Desactivar redirects del cliente HTTP y denegar respuestas sin política válida | Corregido; suite de biblioteca 16 pruebas |
| PT-06 | Medio: persistencia prolongada de credenciales administrativas en localStorage | Configuración del portal usaba local y restauraba el contenido como confiable | sessionStorage, retirar copia local y validar ID token antes de exponer sesión/claims | Mitigación parcial; aislamiento BFF pendiente |
| PT-07 | Alto en cadena de build: inventario npm con avisos conocidos | 122 entradas de paquetes afectados al inicio; incluye herramientas y transitivas, no 122 exploits | Angular 20.3.33, herramientas Angular 20.3.39 y correcciones compatibles del lockfile | Runtime sin coincidencias; inventario completo mantiene 71 entradas |

Las gravedades son valoraciones de impacto y condiciones observadas, no CVSS calculado ni explotación del despliegue real. Para PT-03/PT-04 no se ha demostrado toma de una cuenta real. PT-05 demuestra cambio de origen lógico de políticas; no afirma exfiltración de Basic a otro host.

El informe anterior [SECURITY_REVIEW_2026-10-07.md](SECURITY_REVIEW_2026-10-07.md) documenta correcciones que ya existían al empezar: aislamiento de roles/audiencias, límites de administración delegada, digests, cifrado GCM, PKCE, refresh reuse, revocación y concurrencia. No se atribuyen a esta ejecución ni se asume que estuvieran desplegadas. Se volvieron a ejecutar las suites existentes.

## Pendientes que impiden declarar el estándar alcanzado

| ID | Trabajo | Prioridad | Responsable propuesto | Criterio de cierre |
| --- | --- | --- | --- | --- |
| GAP-01 | Migrar toolchain Angular/Nx/Analog/Rspack/Vitest afectado; valorar cada advisory y dependencia usada | P0 | Frontend / DevSecOps | Inventario completo sin críticos/altos pendientes, o excepción con justificación, owner y vencimiento; builds y regresiones de consumidores |
| GAP-02 | Completar cobertura y controles de aceptación del build actual | P0 | Backend | verify supera los umbrales realmente configurados; no rebajar ni saltar el gate para aprobar |
| GAP-03 | Validar TLS público/DB/SMTP, proxy, cookies reales, límites JSON, HA y rate limit compartido | P0 | Plataforma | Evidencia de staging con configuración equivalente a producción y sin bypass entre nodos |
| GAP-04 | Aislar tokens administrativos de JavaScript mediante BFF/HttpOnly y reautenticación privilegiada | P1 | Frontend / Backend / IAM | Amenaza XSS evaluada, CSRF en BFF, revocación coherente y pruebas de sesión |
| GAP-05 | MFA resistente a phishing para acciones privilegiadas; correo/tarjeta no cubren ese objetivo | P1 | IAM / Backend | WebAuthn u opción equivalente verificada, recuperación y enrolamiento robustos |
| GAP-06 | Triage completo de SAST y análisis de plugins/build y paquetes propios | P1 | Backend / DevSecOps | Cada aviso de seguridad tiene decisión y evidencia; cero errores de análisis |
| GAP-07 | Fuzzing, cargas adversarias y concurrencia ampliada | P1 | Pentester / Backend | Invariantes de las matrices y límites de recursos verificados contra MariaDB y proxy |
| GAP-08 | Conformidad OpenID, auditoría independiente y pentest autenticado del despliegue | P1 | IAM / Pentester independiente | Informes y retest completos; sin hallazgos críticos/altos pendientes |
| GAP-09 | Secretos/historial, rotación legacy, backups, retención, alertas y respuesta a incidentes | P1 | Plataforma / SOC | Restauración y rotación ejercitadas, alertas simuladas y runbooks probados |

El inventario npm completo mantiene **3 críticas, 45 altas, 22 moderadas y 1 baja**, por paquetes afectados y propagación en árbol; varios IDs/advisories se repiten entre paquetes. Las tres entradas críticas corresponden a herramientas de pruebas/ejecución como Vitest, tinypool y piscina. `npm audit --omit=dev` sobre el lockfile entregado devuelve cero coincidencias. Esto reduce el riesgo del bundle, pero no elimina el riesgo de ejecutar herramientas afectadas en CI o en un dev server. El análisis histórico se conserva en [dependency-findings-2026-10-07.csv](../security/evidence/dependency-findings-2026-10-07.csv) y los JSON fechados.

No se aplicó una actualización mayor automática del monorepo: la solución sugerida por npm cruza ramas de Angular/Nx y requiere validar otros consumidores fuera del portal auditado. Se completaron los parches compatibles y se proporciona el trabajo concreto de migración. Los checks globales siguen informando fallo mientras existan los avisos bloqueantes. No se permite ocultarlos con --force, exclusiones genéricas o un resultado de runtime presentado como inventario completo.

## Reglas de ejecución

Comprobaciones ejecutadas en esta auditoría:

| Comprobación | Evidencia y resultado |
| --- | --- |
| Servidor, última ejecución completa de tests | 142 casos, cero fallos/errores/omitidos; verify termina en fallo del gate de cobertura |
| MariaDB aislada, repetición final | 30 casos HTTP/transaccionales, cero fallos/errores/omitidos; contenedor eliminado |
| Biblioteca | 16 casos y verify aprobado |
| Frontend auth / portal | 28 regresiones de seguridad y 1 smoke test aprobados; TypeScript y bundle de producción comprobados |
| SAST servidor | 250 avisos; gate existente de prioridad alta aprobado, triage completo todavía pendiente |
| OSV | 130 coordenadas públicas del servidor y 34 de biblioteca, cero coincidencias en consultas completas |
| npm | Cero coincidencias runtime; 71 entradas de paquetes afectados en inventario completo |
| Secretos de fuentes actuales | Gitleaks aprobado en los tres proyectos con las exclusiones registradas |
| Historial | Servidor: 75 commits y 2 coincidencias revisadas como delimitadores de parser PEM; frontend: 95 commits, cero coincidencias; biblioteca: no tiene commits que inspeccionar |

La aceptación de verify exige 90 % de líneas y ramas. La ejecución final de esta auditoría observó aproximadamente 83,7 % de líneas y 68,9 % de ramas. Otras tareas añadieron pruebas mientras se trabajaba; hubo una ejecución intermedia con errores de compilación que ya no aparecen en el retest final. No se cambió ni saltó el umbral. Los resultados del runner original y los retests posteriores se guardan por separado para no convertir una ejecución fallida en una aprobada.

Los resultados son locales y fechados. Los hashes de fuentes identifican el árbol recopilado; no prueban que todos los runs anteriores se ejecutaran exactamente sobre ese árbol en presencia de cambios concurrentes.

La ejecución actual se limita a código y fixtures locales: H2, MariaDB desechable ligada a 127.0.0.1, SMTP simulado y dominios de prueba. No se usan usuarios ni volcado privados como fixtures. Los escáneres de avisos consultan coordenadas de paquetes; el análisis de secretos es local y redactado. La instalación npm de comprobación empleó copias temporales del lockfile y tarballs públicos con validación de integridad; las configuraciones y credenciales de CodeArtifact no se modificaron. Los archivos temporales y node_modules quedan fuera de Git.

Para ejecutar la fase externa hay que definir hosts/IP y rutas exactos, staging equivalente, cuentas de cada rol y app, franja de trabajo, límites de peticiones, contacto de incidencias y alcance de servicios de terceros. Una URL pública por defecto en application.yml no es un target de pentest aprobado. Las pruebas activas no se redirigen a producción por conveniencia.

Comenzar con máximo 2 peticiones/s y concurrencia 2 por escenario en staging; aumentar solo después de medir CPU, memoria, pool DB, Argon2, SMTP y errores. Establecer antes de la prueba un presupuesto total y el umbral de parada. Detener ante corrupción de datos, exposición accidental de datos reales, alerta operativa o error inesperado sostenido. Credential stuffing, carga, smuggling, pruebas de recuperación y envíos masivos se separan del pentest funcional y usan datos desechables.

Toda evidencia identifica caso, commit/estado de árbol, hash de fuentes/lock, entorno/runtime, fecha, usuario/rol fixture, precondiciones, petición redactada, resultado esperado/observado, estado antes/después y retest. No guardar tokens reutilizables, OTP ni claves reales en tickets. Para hallazgos altos, una persona distinta de quien implementa revisa la corrección y el retest.

## Plan de trabajo y entregables

| Fase | Tiempo orientativo | Acciones | Entregable y aceptación |
| --- | --- | --- | --- |
| 0. Inventario | 1–2 días | Endpoints, assets, trust boundaries, versiones, propietarios y diagramas; fijar scope | Threat model y baseline firmados por owner |
| 1. Bloqueantes | 3–5 días | GAP-01/02/03, rotación de material expuesto si procede y staging aislado | Build íntegro, advisories triados, entorno reproducible |
| 2. Auth/OAuth/MFA | 4–6 días | AUTHN, MFA, SESSION y OAUTH; probar flujos positivos/negativos y carreras | Evidencias HTTP/DB y conformidad OIDC, sin bypass |
| 3. Autorización | 3–4 días | AUTHZ con matriz actor × app × objeto × método; caché y endpoints Basic | BOLA/BFLA/tenant isolation verificadas, sin mutaciones ajenas |
| 4. Browser/API | 3–4 días | INPUT/BROWSER/FILES: inyección, CSRF, CORS, CSP, storage y tokens | Resultados Chromium y API; sin exfiltración ni ejecución de scripts |
| 5. Infra/build | 3–5 días | CRYPTO/INFRA/SUPPLY/AUDIT: TLS, secretos, privilegios, artefactos, CI | SBOM y configuración revisados; backups/alertas ejercitados |
| 6. Resiliencia | 2–3 días | Límites, fuzzing acotado, recuperación y carreras en MariaDB/HA | Métricas, invariantes y umbrales documentados |
| 7. Retest externo | 3–5 días | Pentest independiente, cierre de tickets y filas ASVS | Informe final y aceptación de riesgos residuales |

Estimación inicial: aproximadamente 4–6 semanas de trabajo de un equipo pequeño, condicionada por migraciones, disponibilidad del staging y defectos encontrados. No es un compromiso de calendario. Una fila ASVS pendiente o un caso planificado no cuenta como ejecutado. Añadir escenarios cuando cambie una frontera, endpoint, rol o dependencia; no congelar el programa en los 148 iniciales.

Para BOLA/BFLA crear dos apps A/B, dos usuarios por app, un admin delegado de A, otro de B, un superadmin y clientes públicos/confidenciales independientes. Registrar para cada objeto su owner en DB. Repetir GET/POST/PUT/DELETE y HEAD/OPTIONS donde apliquen con ID propio, ajeno, inexistente y vínculo appCode incorrecto. Comprobar filas, auditoría y tokens después de cada rechazo. Para autorizaciones sin endpoint público (p. ej. recuperación), justificar N/A con inventario y revisión de ruta/código, no por omitir el caso.

Para fuzzing usar corpus fijo de parámetros OAuth, Unicode, duplicados, tamaños, Content-Type y JSON; guardar semilla y casos mínimos. ZAP debe autenticarse con fixtures y recorrer los flujos del portal; no confundir un scan anónimo de estáticos con el pentest autenticado. Las alertas del scanner se validan manualmente. Para SQL/SSRF/XML/files, confirmar primero si existe el sink; un caso sin funcionalidad aplicable se cierra con evidencia N/A y revisión.

## Criterios de aceptación y operación continua

Para release de este alcance: cero críticos/altos sin corregir o excepción explícita y fechada; todos los ASVS aplicables de L1–L3 con evidencia suficiente; todos los escenarios críticos de permisos y token con casos positivos, negativos y concurrencia pertinentes; build completo y gates de cobertura existentes aprobados; SAST y SCA completos; secretos rotados cuando corresponda; TLS, cookies y rate limit verificados en entorno real; conformidad OIDC y retest externo realizados. Las excepciones documentan impacto, exposición, compensación, owner y caducidad; no se sustituyen por un comentario de scanner.

SLA propuesto desde confirmar aplicabilidad: críticas contención inmediata y corrección prioritaria; altas objetivo 7 días; medias 30; bajas 90. El propietario debe ratificarlo según exposición y capacidad. Releases ejecutan suites y scans; cambios de auth/roles/crypto exigen revisión de amenazas; advisories se revisan continuamente en CI; un pentest completo se repite tras cambios relevantes y al menos anualmente. Este documento no crea una automatización ni notificaciones.

## Repetir las comprobaciones

```powershell
# Desde auth-server, con Maven/Java configurados:
.\scripts\verify_security.ps1 -MariaDb -Secrets -Frontend
# Si el node del PATH no cumple, seleccionar Node 22.12+:
.\scripts\verify_security.ps1 -Frontend -NodeDirectory 'C:\ruta\node\bin'
```

Instalar previamente dependencias del frontend con el lockfile y acceso a los registries previstos; utilizar un Node soportado por sus herramientas. La máquina de esta revisión tenía Node 18 en PATH y Java 21.0.2; las pruebas frontend se ejecutaron con el Node 24.19.0 disponible en el runtime local de Codex. El Java de despliegue debe actualizarse a un parche mantenido y probarse. No modificar variables globales del usuario para resolver el runtime de una auditoría.

El runner conserva `target/security/checks.json`, recoge fallos y continúa comprobaciones independientes, y termina distinto de cero si cualquier gate falla. El gate SAST existente solo bloquea prioridad alta; el estándar del programa exige además cerrar el triage de avisos de seguridad de prioridad inferior, cuyo inventario histórico está en [static-findings-2026-10-07.csv](../security/evidence/static-findings-2026-10-07.csv). `test-matrix.csv` y `asvs-controls.csv` son registros de trabajo, no tests ejecutables.

Para regenerar el catálogo, descargar por separado el JSON oficial fijado en catalog-metadata.json y ejecutar `python scripts/build_security_catalog.py ruta\asvs.json`. Esto reinicia el inventario de planificación; no usarlo para sobrescribir decisiones/evidencias de una campaña ya completada. Guardar los registros editados bajo control de versiones.

La aceptación del programa está **pendiente**. La auditoría local tiene resultados útiles y mitigaciones reproducibles; el sistema desplegado, sus servicios reales, la cadena completa de build y la totalidad de controles L3 todavía requieren las verificaciones anteriores.
