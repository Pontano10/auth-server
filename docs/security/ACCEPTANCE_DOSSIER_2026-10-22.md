# Dossier de aceptación y riesgos residuales — 22 de octubre de 2026

## Decisión

`release_accepted=false`, `asvs_l3_verified=false` y `oidc_certified=false`. El alcance OPS-06
cierra la documentación y el triage de esta campaña; **no acepta una release ni certifica el
sistema**. auth-server sigue en `0.1.0-SNAPSHOT`. El entorno probado es preproducción/staging.

El análisis cubre `auth-server`, `auth-rs-lib` y el portal extraído `portal-admin`. No se infiere
conformidad del conjunto ConsBonela ni de otras aplicaciones consumidoras.

## Resultados reproducibles

| Componente | Evidencia del 22-10-2026 | Resultado y límite |
| --- | --- | --- |
| auth-server | JDK 25: `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs` | Build correcto; 771 pruebas, 0 fallos, 0 errores, 1 omitida; 96,47 % de líneas y 90,07 % de ramas. El umbral de 90 % pasa por 0,07 puntos de rama. |
| SpotBugs/FindSecBugs | `target/spotbugsXml.xml`, gate `scripts/check_static_analysis.py` | 334 observaciones: 103 P2, 231 P3, 0 P1; cero errores de análisis y cero clases ausentes; gate correcto. No equivale a cero vulnerabilidades. |
| auth-rs-lib | JDK 25, `mvnw clean verify`; `javac --release 21` | Build correcto; 48 pruebas, sin fallos ni omitidas. Verifica los contratos de la biblioteca, no el OP OIDC ni una aplicación completa. |
| portal-admin | CI del PR [#15](https://github.com/construk/portal-admin/pull/15), ya fusionado | Node 24.21.0/npm 11.19.0; instalación limpia; formato, tipos, lint, 70 unitarias y build pasaron; Playwright 17 correctas y 6 omitidas por requerir servidor real. `npm audit` completo/runtime: 0. |
| OSV | [154 coordenadas públicas del servidor](evidence/osv-server-2026-10-22.json) y [38 de la biblioteca](evidence/osv-library-2026-10-22.json) | Consulta completa; 0 advisories. Los artefactos privados SNAPSHOT no son coordenadas OSV públicas y figuran como excluidos. |

La corrección de Vite limita un override de `@angular/build` a Vite 8.3.4, sin cambio mayor de
Angular ni instalación forzada. El lockfile actual conserva el SHA-256 registrado en la
[evidencia del portal](https://github.com/construk/portal-admin/blob/main/docs/audit/npm-remediation-2026-10-22.json).

## Triage de SAST

`docs/security/static-findings.csv` contiene una fila por observación, con prioridad, ubicación,
disposición, estado, responsable y razón. Se genera con
`python scripts/export_static_findings.py target/spotbugsXml.xml`. La auditoría anterior se
conservó como `docs/security/evidence/static-findings-2026-10-07.csv`.

- 130 observaciones `SPRING_ENDPOINT` son marcadores de inventario. No prueban que una ruta esté
  expuesta ni que esté bien protegida; el control de acceso se verifica con las reglas y pruebas
  de cada ruta.
- 176 quedan como `REVISION_DIFERIDA`: exposiciones de estado mutable, normalización Unicode,
  excepciones amplias y entradas servlet requieren evaluación contextual. La revisión de código
  independiente se mantiene aplazada por decisión del propietario. No se han renombrado como
  falsos positivos.
- 28 tienen controles, alcance o ausencia de impacto de seguridad documentados. Entre los
  ejemplos revisados: consultas de retención constantes con bind parameters, cookies BFF
  `__Host-`/Secure/HttpOnly, `returnTo` limitado al portal, longitudes acotadas para los patrones
  señalados, identificador de correlación bajo allowlist y digest comparado con
  `MessageDigest.isEqual`.

En este trabajo se redujeron datos de excepción en logs BFF y del handler de recursos estáticos;
se normalizaron comparaciones de texto con `Locale.ROOT`, se hizo explícito el manejo de `null`
en `SecretEnvelope` y se acotó el ancho de `StringUtils.padLeftZeros`. Las regresiones de utilidad
y la suite completa pasaron. Los hallazgos restantes de calidad y los 176 elementos diferidos
siguen visibles en el CSV.

## ASVS y conformidad de protocolo

La matriz [ASVS 5.0.0](asvs-controls.csv) contiene 345 filas: 333 con aplicabilidad
`POR_DETERMINAR` y 12 con `NO_APLICA_PROPUESTO`, todas aún pendientes de verificación/revisión.
El objetivo L3 no se ha alcanzado ni se presenta como certificación. Los requisitos se deben
mapear a componentes y evidencias antes de cerrar su verificación.

Las pruebas locales cubren flujos OIDC seleccionados y contratos de interoperabilidad. No se
ejecutó una suite oficial de certificación de OpenID Connect, un pentest independiente ni una
validación integral de todos los Relying Parties. Publicar Discovery, pasar las pruebas del
servidor o alcanzar el umbral de cobertura no establece por sí mismo conformidad con OIDC.

## Evidencia operativa OPS-05

El [informe de staging](../history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md) registra el entorno
`infraestructura-ia` con `auth.construk.es` detrás de Cloudflare Tunnel:

- Gmail por SMTP STARTTLS verificado aceptó el único correo de prueba autorizado; el propietario
  confirmó su recepción.
- 80 logins válidos, 80 intercambios y 80 revocaciones a 8 ciclos/min durante 623,9 s; login
  p50 313 ms, p95 395 ms y p99 609 ms; no hubo errores HTTP ni 429.
- PostgreSQL requirió TLS `verify-full`; se rechazó conexión TCP sin TLS. Readiness respondió a
  caída y recuperación de la base.
- Snapshot Restic cifrado en Google Drive: `20261021T234634Z`; `restic check --read-data` y
  restauración aislada pasaron en 22 s con checksums verificados. El horario crea copia diaria a
  las 03:15 Europe/Madrid. RTO ≤30 minutos y RPO ≤24 horas son los objetivos aprobados.

Es una base pequeña de staging. No se cronometró de extremo a extremo la recuperación hasta
`healthy`, no se demostró HA ni se validó capacidad a escala de producción. Tras una restauración,
tokens JWT ya emitidos pueden aceptarse offline hasta un máximo de 300 s más el margen de reloj
del consumidor; el guard de restauración no invalida sesiones locales de los Relying Parties.

## Riesgos y trabajo que sigue abierto

| Riesgo | Estado y acción de cierre |
| --- | --- |
| Aplicabilidad y evidencia ASVS | 333 controles por determinar y 12 N/A propuestos; IAM/seguridad debe revisar el inventario, asignar propietario y demostrar cada control aplicable. |
| Revisión contextual de SAST | 176 filas diferidas; backend debe revisar sinks y estado mutable antes de producción, sin convertirlas en aceptaciones genéricas. |
| Conformidad OIDC y consumidores | Ejecutar interoperabilidad/certificación oficial y retest autenticado sobre la configuración candidata; incluir cada RP real. |
| Resiliencia de producción | Repetir RTO/RPO, backup/restore, carga y fallos con volumen y configuración representativos; evaluar HA por separado. |
| Riesgo posterior a restore | Mantener mantenimiento/introspección online durante la ventana JWT y resolver estado local de los RPs antes de reabrir tráfico. |
| Release 0.1.0 | La primera publicación y su etiqueta en auth-e2e siguen a decisión del propietario (REL-01). |

OPS-06 puede cerrarse como entrega documental y clasificación inicial de hallazgos. La release
solo se acepta cuando los criterios pendientes anteriores tengan evidencia revisada y exista una
decisión explícita del responsable.
