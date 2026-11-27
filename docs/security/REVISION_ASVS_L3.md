# Revisión de los controles ASVS nivel 3

Revisión del 27-11-2026 de los 92 requisitos de nivel 3 de ASVS 5.0.0. La clasificación fila a fila está en
[`asvs-controls.csv`](asvs-controls.csv) (columnas `aplicabilidad`, `estado`, `responsable`, `evidencia`,
`justificacion`). Es **evidencia local**, revisada leyendo el código y las guías: no es una certificación ni
una auditoría externa (P3.9).

## Resultado

| Estado | Controles | Qué significa |
|---|---|---|
| Cumplido con evidencia local | 32 | Hay código, prueba o guía que lo demuestra |
| Parcial | 42 | Hay parte hecha o depende de un ajuste que está apagado por defecto |
| Brecha | 5 | No está hecho; los cinco dependen de una decisión de Cons |
| Por comprobar por Cons | 2 | Configuración de Cloudflare (OCSP y ECH) |
| No aplica (propuesto) | 11 | No existe esa función (CSV, ficheros comprimidos, push, WebRTC…) |

17 controles tienen a Cons como responsable porque dependen de infraestructura, coste o de cambiar un
contrato. El resto queda en manos del responsable de seguridad.

## Cubierto en este cambio

- **10.4.13 PAR por cliente:** `PUT /admin/clients/{id}/par` (step-up y auditoría `CLIENT_PAR_SET`), en el
  portal junto a DPoP y en la configuración exportada. Apagado por defecto.
- **3.4.7 Informes de CSP:** la CSP del servidor y del portal informa a `POST /csp-report`, que guarda solo
  la directiva y el origen bloqueado y cuenta `auth.csp.violations`.
- **3.4.8 y 3.5.8:** `Cross-Origin-Opener-Policy: same-origin` (ajustable con
  `AUTH_CROSS_ORIGIN_OPENER_POLICY`) y `Cross-Origin-Resource-Policy: same-site` en todas las respuestas.
- **5.2.6 y 14.2.8:** fotos de perfil y logos se rechazan si miden más de 4096 px por lado y se guardan sin
  EXIF, XMP, IPTC, comentarios ni textos.
- **3.1.1, 8.1.3, 11.1.4, 15.1.4, 15.1.5:** documentación de esta página y del
  [inventario criptográfico](INVENTARIO_CRIPTOGRAFICO.md).

## Requisitos del navegador (3.1.1 y 3.7.5)

| Función | Para qué | Si el navegador no la tiene |
|---|---|---|
| HTTPS y TLS 1.2 o superior | Todo | No se conecta (Cloudflare lo rechaza) |
| HSTS | Evitar la primera visita en HTTP | Funciona, pero sin esa protección |
| Cookies `Secure`, `HttpOnly` y `SameSite` | Sesión y BFF | No se puede iniciar sesión |
| CSP nivel 2, COOP y CORP | Frenar XSS, tabnabbing e inclusión entre sitios | La página funciona con menos protección; no se avisa |
| Cabeceras `Sec-Fetch-*` | Rechazar peticiones entre sitios | Se aplica la comprobación de origen y el token CSRF |
| WebAuthn | Passkeys | La opción de passkey no aparece; quedan contraseña y otros factores |

Se admiten las dos últimas versiones de Chrome, Edge, Firefox y Safari. No se bloquea a navegadores antiguos.

## Atributos de contexto usados para decidir (8.1.3 y 8.1.4)

Solo al iniciar sesión, y siempre para pedir un segundo factor, nunca para bloquear (decisión P2.11):
navegador e IP ya vistos (comparados como hash), ráfaga de contraseñas erróneas (`IDENTITY_RISK_FAILED_BURST`
en `IDENTITY_RISK_FAILED_WINDOW_MINUTES`) y User-Agent automatizado. Detalle en
[TOTP.md](../TOTP.md#acceso-inusual-segundo-factor-por-riesgo). La autorización no usa hora, ubicación ni
dispositivo.

## Componentes de riesgo (15.1.4)

| Componente | Por qué es de riesgo | Protección |
|---|---|---|
| Nimbus JOSE + JWT | Analiza tokens y claves que llegan de fuera | Algoritmos permitidos explícitos; sin `none`; versión fijada y OSV en CI |
| webauthn4j | Analiza CBOR y atestaciones de autenticadores | Solo ceremonias con reto propio; versión fijada |
| Jackson | Analiza todo el JSON de entrada | Sin tipado polimórfico; límites de tamaño de cuerpo |
| Bouncy Castle | Criptografía de bajo nivel (Argon2) | Solo a través de Spring Security |
| SendMail / Jakarta Mail | Construye correos con datos del usuario | Destinatario único validado; sin cabeceras del usuario |
| Apache HttpClient 5 y `java.net.http` | Llamadas salientes a destinos configurados | Destinos validados al registrarlos; tiempos máximos |

## Funcionalidad peligrosa (15.1.5)

- Subida de imágenes (`PersonalDataService`, `AppBranding`): se validan firma, estructura y tamaño sin decodificar.
- Llamadas salientes a URL configuradas (back-channel logout, webhooks, federación, HIBP): solo HTTPS y
  destinos dados de alta por un administrador.
- Importación de configuración (`ConfigTransferService`): JSON validado, plan previo y step-up.
- Cifrado y firma con claves propias (`SecretEnvelope`, `AdminKeyService`).
- Proxy BFF (`BffApiProxyController`): reenvía solo a la API propia con cabeceras filtradas.

Todo corre en un contenedor sin acceso a otros servicios salvo la red de la BD (15.2.5, parcial).

## Lo que depende de Cons

| Control | Qué hace falta | Recomendación |
|---|---|---|
| 3.7.4 | Meter construk.es en la lista de precarga HSTS | Esperar: afecta a todos los subdominios y tarda meses en deshacerse |
| 6.3.6 | Que el código por correo deje de valer como segundo factor por defecto | Mantener el valor actual y apagarlo por cliente cuando lo pida L3 |
| 6.4.6 | Quitar al superadmin la opción de fijar la contraseña de otra persona | Sustituirla por el envío del enlace de recuperación (cambia un contrato del portal) |
| 2.3.5, 8.4.2 | Doble aprobación en más acciones y postura del dispositivo de administradores | Ampliar la doble aprobación a dar superadmin y borrar aplicaciones |
| 8.2.4 | GeoIP (P2.11 opción C) | Sin cambios hasta tener más consumidores |
| 4.2.3, 4.2.4, 11.6.2, 12.1.4, 12.1.5, 14.2.5 | Revisar en Cloudflare: HTTP/2, TLS y PQ híbrido, OCSP, ECH y que no cachee HTML | Comprobación de 15 minutos en el panel |
| 11.7.1 | Servidor con cifrado de memoria | No compensa en el entorno de pruebas |
| 12.3.5 | TLS mutuo entre servicios internos | Solo si se separan servicios en varias máquinas |
| 13.1.4, 13.3.4 | Calendario de rotación de secretos | Anual para claves de cifrado y pepper, semestral para la de firma |
| 13.3.3 | HSM o vault para las claves | Valorar al pasar a producción |
| P3.9 | Pentest externo | Antes de declarar L3 a un cliente |

## Siguientes pasos sin Cons

Los parciales del responsable de seguridad se atienden en la hoja de ruta (P1.4): revisión automatizada de
ReDoS (1.3.12), aviso de acceso con segundo factor fallido (6.3.5), medir tiempos de recuperación y registro
(6.3.8), recordatorio antes de caducar una contraseña (6.4.5), tabla única de tiempos y reintentos por sistema
externo (13.1.2, 13.1.3) y prueba de métodos HTTP no admitidos (4.1.4).
