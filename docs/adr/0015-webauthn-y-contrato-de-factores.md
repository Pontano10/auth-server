# ADR 0015: motor WebAuthn y contrato de factores

Fecha: 2026-10-18. Estado: aceptado e implementado en MFA-01; aceptación local verificada.

## Decisión

Usar **WebAuthn4J Core 0.31.11.RELEASE**, licencia Apache-2.0, como motor de validación
de registro y assertions. Maven Central publica esa versión; su POM declara Jackson 3.2.3.
Se alinea el BOM Jackson del proyecto en **3.2.3**, evitando combinar sus componentes con
la versión 3.1.7 anterior. Las anotaciones compartidas se fijan en **2.22**, requeridas por
el BOM 3.2.3; el BOM Jackson 2 importado antes por Boot imponía 2.21 y provocaba
`NoSuchMethodError` en las primeras pruebas. Se conserva el fallo y su corrección. Java 21 satisface el requisito Java 17+ de la biblioteca.
La combinación resuelta supera los controles coordinados de dependencias y regresión con
los umbrales existentes; el informe de MFA-01 conserva la evidencia y sus límites.

| Alternativa | Evaluación |
| --- | --- |
| WebAuthn4J Core 0.31.11 | Seleccionada: validación especializada y Jackson 3. El adaptador del proyecto conserva sus transacciones, propiedad, revocación y sesión OP |
| Spring Security WebAuthn 7.0.7 | Alternativa válida de integración completa; su POM usa WebAuthn4J 0.31.6. Activar sus filtros y repositorios por defecto sin adaptar la sesión podría crear otro camino de autenticación y persistencia. No se activa en este incremento |
| Yubico 2.10.1 | Alternativa mantenida, licencia BSD-2-Clause, con API RP completa; incorpora una pila JSON 2 y otras dependencias que aquí no son necesarias. Su aviso YSA-2026-02 afecta versiones anteriores corregidas, no justifica calificar esta versión como vulnerable |
| Validación criptográfica propia | Descartada: CBOR/COSE, datos firmados y comprobaciones WebAuthn corresponden a una biblioteca especializada |

Fuentes: [versión WebAuthn4J](https://github.com/webauthn4j/webauthn4j/releases/tag/0.31.11.RELEASE),
[POM publicado](https://repo.maven.apache.org/maven2/com/webauthn4j/webauthn4j-core/0.31.11.RELEASE/webauthn4j-core-0.31.11.RELEASE.pom),
[referencia y licencia](https://webauthn4j.github.io/webauthn4j/en/),
[Spring Passkeys](https://docs.spring.io/spring-security/reference/7.0/servlet/authentication/passkeys.html),
[Yubico](https://github.com/Yubico/java-webauthn-server/releases/tag/2.10.1),
[licencia Yubico](https://github.com/Yubico/java-webauthn-server/blob/2.10.1/COPYING) y
[YSA-2026-02](https://www.yubico.com/support/security-advisories/ysa-2026-02/).

## Frontera del incremento

MFA-01 entrega motor verificable y catálogo de proveedores. **No publica endpoints ni permite
login/enrolamiento con passkeys**. El proveedor WebAuthn figura como preparado para validación,
no disponible para login. MFA-02 conecta persistencia, transacciones y navegador; MFA-03 aplica
step-up a acciones privilegiadas; MFA-04 añade su aceptación completa.

Un resultado criptográfico válido no autentica por sí solo: el llamante debe recuperar el reto
persistido, comprobar contexto vigente y consumirlo atómicamente antes de registrar evidencia.
El motor aislado puede validar dos veces el mismo reto si se lo proporciona de nuevo. No sustituye
el almacén de retos ni las barreras transaccionales del servidor. La biblioteca actualiza el
objeto CredentialRecord recibido tras verificar; MFA-02 trabajará con un snapshot y confirmará
contador/flags junto al consumo del reto, sin dirty checking prematuro.

## Identidad del RP y política

- RP ID es el host, sin esquema, puerto ni contexto HTTP. El contexto `/auth-server` no limita
  el alcance de una credencial WebAuthn dentro del origen.
- Primer contrato: RP ID igual al host de cada origen permitido, HTTPS y puertos exactos.
  No admite comodines, subdominios implícitos, `Host`/Forwarded del solicitante ni orígenes
  suministrados por el navegador como configuración de confianza. No amplía a dominios padre.
- Se rechazan respuestas de contexto cross-origin. Iframes y native-app associated domains
  conservan contrato separado; no se aceptan por analogía con un redirect OAuth.
- UP se exige siempre. Registro, alta adicional, recuperación de passkey y step-up exigen UV.
  La política puede permitir UP sin UV únicamente en autenticación ordinaria, sin afirmar UV.
- Inicialmente se negocian ES256 y RS256 y attestation `none`. No se afirma identidad de
  dispositivo, clave no exportable, custodia hardware ni certificación de autenticador.
- Una passkey sincronizada se admite. BE es una propiedad estable y BS puede cambiar.
  Contador cero no equivale a clonación; una regresión de contador no cero se rechaza conforme
  al motor. Persistir el nuevo contador y los flags se hace bajo bloqueo/CAS en MFA-02.

Reglas contrastadas con [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/). Los navegadores
con API de credenciales WebAuthn son el objetivo; plataforma, PIN/biometría, claves externas y
sincronización dependen del autenticador. El navegador de cada plataforma y las claves físicas
conservan aceptación propia: no la demuestra una firma sintética ni Chromium virtualizado.

## Persistencia y sesiones: contrato para MFA-02

Se crearán credenciales con propietario obligatorio, RP ID, credential ID único, user handle
aleatorio estable por identidad/RP (sin email), clave pública COSE, contador, UV inicializada,
BE/BS, transports informativos, etiquetas acotadas y fechas de alta/uso/revocación.
No se persisten claves privadas. El ID o el user handle recibidos no eligen libremente el dueño.

Los retos serán aleatorios de 32 bytes, de un uso, con propósito, sujeto esperado, sesión OP,
transacción, época y versión de política; expiración absoluta de cinco minutos como máximo.
Generar opciones es POST protegido por CSRF y límites. Una firma válida de otro usuario, RP,
origen, propósito o reto no cambia credenciales ni concede acceso. Los errores son genéricos
y no contienen datos firmados. El registro exige prueba reciente conforme al estado actual
del usuario y no ofrece bootstrap mediante un bearer de aplicación.

Tras autenticación, la sesión OP y el grant conservan método, instante real, UP/UV y el vínculo
a la credencial verificada. Refresh no actualiza esa evidencia. Se podrá reutilizar MFA SSO
solo si época, credencial, política y recencia siguen vigentes y el cliente no exige una prueba
nueva. `prompt=none` no provoca interacción. El detalle de integración y sus pruebas se entrega
en MFA-02, incluyendo el hallazgo M2/W3 de la revisión externa.

No se cambia todavía `AuthenticationEvidence` ni se acepta un AMR WebAuthn en recencia. El
catálogo centraliza los tres métodos actuales admitidos. El AMR WebAuthn propio se reservará
para una ceremonia real; no se fabrica `hwk`, `swk`, `fpt`, `face` o ACR por observar UV/BE.

## Recuperación y acciones privilegiadas

Email, coordenadas y respaldo conservan su utilidad y contratos actuales. No acreditan por sí
solos una recuperación de garantía WebAuthn. La recuperación de una identidad que exija
passkeys dará acceso limitado al procedimiento de re-enrolamiento; no habilita las acciones
que exijan una passkey hasta completar una nueva ceremonia con UV. El respaldo no se usa
como sustituto silencioso de una política que exige WebAuthn.

MFA-03 vinculará evidencia a sujeto, sesión, acción, parámetros relevantes, época, versión y
plazo. La doble aprobación conserva su procedimiento externo y no prueba dos personas por
tener dos cuentas. Desactivar/reponer factores revoca por el servicio común y deja auditoría.

La revisión externa del 17-10 incluye además hallazgos de privilegios, costes de secretos,
proxies, provisioning y operación. No se dan por revalidados ni resueltos por seleccionar una
biblioteca WebAuthn. CI y publicación tampoco se aceptan a partir de documentos históricos.

Aceptación: [informe MFA-01](../history/PLAN_ACCION_AVANCE_MFA01_2026-10-18.md). Contrato de uso y
fronteras: [WebAuthn](../WEBAUTHN.md).
