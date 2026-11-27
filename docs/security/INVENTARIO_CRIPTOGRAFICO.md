# Inventario criptográfico

Revisado el 27-11-2026 (ASVS 11.1.3 y 11.1.4). Es la lista de todo lo que cifra, firma, resume o genera
números aleatorios en Auth Server, con el plan para cambiar de algoritmo.

## Cómo se ha encontrado (11.1.3)

Búsqueda en `apps/auth-server/src/main/java` y en los SDK de `Cipher`, `Mac`, `MessageDigest`, `Signature`,
`KeyPairGenerator`, `SecureRandom`, `JWSAlgorithm`, `PasswordEncoder` y nombres de algoritmo entre comillas.
Repetirla al cerrar cada hito (`/estabilizar`) y cuando entre una dependencia criptográfica nueva. No hay
todavía una herramienta automática (CBOM); queda como mejora.

## Inventario

| Uso | Algoritmo | Dónde | Clave y dónde vive |
|---|---|---|---|
| Firma de id_token, access token JWT y logout token | RS256 (RSA 2048), PS256, ES256 (P-256), ES384/ES512 | `AdminKeyService`, `TokenService` | Claves de firma en BD cifradas con `SecretEnvelope`; rotación OPS-03 |
| Autenticación de cliente `private_key_jwt` y pruebas DPoP | RS256, PS256, ES256 (verificación) | `ClientAuthenticationService`, `DpopProofService` | Claves públicas del cliente registradas por un administrador |
| Cifrado de secretos en BD (claves de firma, OTP pendientes, secretos TOTP, sesiones BFF) | AES-256-GCM, nonce aleatorio de 96 bits | `SecretEnvelope` | `AUTH_KEY_ENCRYPTION_KEY` (entorno); anteriores en `AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS` |
| Seudónimos de IP, navegador, destinatario y OTP | HMAC-SHA-256 con separación de dominio | `AuditLogService`, `IdentityMailService`, límites compartidos | `AUTH_AUDIT_PEPPER` (entorno) |
| Contraseñas de personas | Argon2id | `SecurityConfig.passwordEncoder` | Sal por contraseña |
| Secretos de cliente | Argon2id con caché verificada unos minutos | `ClientAuthenticationService`, `VerifiedClientSecretCache` | Sal por secreto |
| TOTP | HMAC-SHA-1 (RFC 6238, el que admiten las apps) | `Totp` | Secreto cifrado con `SecretEnvelope` |
| Contraseñas filtradas | SHA-1 por k-anonimato (API de HIBP) | `BreachedPasswordChecker` | Ninguna (no es protección, solo consulta) |
| Huellas y comparaciones | SHA-256, `MessageDigest.isEqual` | PKCE S256, `jkt` de DPoP, hashes de tokens | — |
| Aleatorios (códigos, retos, identificadores) | `SecureRandom` del JDK, 256 bits | PAR, passkeys, invitaciones, sesiones, federación | — |
| Transporte | TLS 1.2/1.3 (Cloudflare en el borde; PostgreSQL con `verify-full`; SMTP con STARTTLS) | Infraestructura | Certificados de Cloudflare y de la BD |

SHA-1 aparece solo donde un estándar externo lo exige (TOTP y la consulta de HIBP); no protege nada propio.

## Plan de migración (11.1.4)

1. **Agilidad ya disponible:** las claves de firma tienen `kid` y se rotan sin cortar el servicio (OPS-03);
   `SecretEnvelope` guarda el identificador de clave en cada valor y descifra con claves anteriores.
2. **Firmas post-cuánticas (ML-DSA, FIPS 204):** cuando Nimbus JOSE y los consumidores (SDK, Gestión,
   marketplace) admitan los algoritmos registrados por IETF para JOSE, añadir una clave ML-DSA junto a la
   actual, publicar ambas en el JWKS y pasar los clientes uno a uno. Sin fecha: depende del ecosistema.
3. **Intercambio de claves:** lo negocia TLS. Activar el intercambio híbrido post-cuántico (X25519MLKEM768)
   en Cloudflare cuando Cons lo decida.
4. **Cifrado simétrico:** AES-256-GCM se considera resistente; no hace falta cambiarlo.
5. **Revisión anual** de este inventario o antes si una autoridad (NIST, CCN) retira un algoritmo.
