# Pruebas de carga

Ensayos de rendimiento de auth-server con [k6](https://grafana.com/docs/k6/latest/) desde uno o varios
PC contra un **entorno aislado** en el VPS de pruebas. No se lanzan en cada cambio: se lanzan antes de
dar por bueno un cambio grande y cada cierto tiempo, y cada ensayo queda registrado por versión para
ver la tendencia.

**Ejecutar en el VPS requiere el «sí» expreso de Cons en el hilo**, igual que un despliegue.

## Cuándo lanzar un ensayo

| Motivo | Perfiles |
| --- | --- |
| Subida de Spring Boot, Spring Security, Hibernate, JDK o PostgreSQL | humo, normal, escalonada |
| Cambios en login, MFA, sesiones, tokens, introspección, límites o criptografía (Argon2, sobres) | humo, normal, escalonada, límites |
| Cambios de esquema o de consultas en tablas grandes (auditoría, sesiones, tokens) | normal, resistencia |
| Cambio de recursos del contenedor (CPU, memoria, pool de conexiones) | escalonada |
| Antes de abrir a más usuarios o a otra empresa | escalonada, pico, resistencia |
| Referencia trimestral, aunque no haya cambios | escalonada |

## Cómo está montado

```
 PC 1 (k6) ─┐                         VPS
 PC 2 (k6) ─┼── túnel SSH ──► 127.0.0.1:18094 ──► proyecto Docker «auth-carga»
 PC n (k6) ─┘                                       ├─ auth-server (misma imagen y límites: 2 CPU, 2 GB)
                                                    └─ PostgreSQL 18.6 desechable (en memoria)
                              deploy/carga/carga.sh metricas ──► servidor.csv (CPU, memoria, steal, conexiones)
```

- **Aislado.** El ensayo no toca `auth-server` ni `infra-db`: usuarios sintéticos, secretos nuevos y
  base en memoria que se borra al parar. Ni la auditoría, ni los límites, ni las sesiones del
  entorno real notan el ensayo, y Gestión y OpenClaw siguen funcionando. Comparte, eso sí, la CPU del
  VPS: lo que se mide es lo que el VPS puede dar en ese momento.
- **Misma imagen.** Por defecto se ensaya `auth-server:local`, la imagen desplegada; el commit se lee
  del portal desplegado. Para ensayar otra versión, construir antes su imagen
  (`docker build -f deploy/vps/auth-server.Dockerfile -t auth-server:carga .` desde ese commit) y
  levantar con `--imagen auth-server:carga`.
- **Sin Cloudflare.** Los generadores entran por un túnel SSH al puerto local, no por
  `auth.construk.es`: Cloudflare podría tomar la carga por un ataque, añade su propia latencia y no
  deja simular muchas IP. Lo que añade Cloudflare se comprueba aparte con un ensayo de humo contra el
  dominio público, si hace falta.
- **Dónde corre k6.** Desde el 25-11-2026 lo recomendado es `carga.sh generar`, que lanza k6 en el
  propio VPS (contenedor limitado a 1 CPU, red del host). El VPS tiene 8 vCPU y auth-server está
  limitado a 2 por instancia, así que el generador no le quita CPU, y las latencias son las de un
  BFF en la misma máquina o red, como el marketplace en su primer escalón. Desde un PC, el túnel
  SSH añade 100-150 ms a cada petición (medido el 25-11: JWKS 8-11 ms en el VPS y 110-200 ms por el
  túnel), más que algunos objetivos de p95: sirve para ver errores, no para juzgar latencias. Varios
  PC solo hacen falta si una carga no cabe en 1 CPU (k6 avisa con `dropped_iterations`).

## Límites de seguridad y cómo no se tropieza con ellos

auth-server limita por IP, por cuenta y por cliente confidencial
([AuthenticationRateLimitFilter](../apps/auth-server/src/main/java/es/construk/authserver/web/AuthenticationRateLimitFilter.java)).
Un generador es una sola IP, así que sin más todo acabaría en 429. El ensayo no los desactiva: los
reparte como lo harían usuarios reales, para medir también su coste.

| Límite | Valor | Cómo se resuelve en el ensayo |
| --- | --- | --- |
| Por IP: `/login` 20/min, `/token` 120/min, `/introspect` 600/min… | por IP de origen | El entorno confía en la pasarela de su red Docker (`AUTH_TRUSTED_PROXIES=172\.31\.250\.1`) y cada navegador virtual manda `X-Forwarded-For` con una IP de `198.18.0.0/15`, rango reservado para pruebas de rendimiento (RFC 2544). 16 384 IP por generador. |
| Por cuenta: 10 logins/min por usuario e IP | por usuario | Los recorridos rotan por miles de usuarios; cada PC usa su propio tramo. |
| TOTP: un código no se puede reutilizar | por usuario | Cada usuario con MFA entra como mucho una vez por minuto. Con 600 usuarios TOTP (2 000 × 0,3) se admiten 600 logins MFA por minuto entre todos los PC; para más, `--usuarios` mayor. |
| Por cliente confidencial: `/token` 120/min, `/introspect` 600/min | por cliente | Modo `capacidad` (por defecto): 20 clientes web y 20 servidores de recursos sintéticos, para medir el servidor. Modo `realista`: un solo cliente y una sola IP de backend, como Gestión hoy, para medir dónde corta el límite. |

El perfil `limites` comprueba que el límite por IP sigue saltando donde debe (600 respuestas por
minuto desde una IP y el resto 429 con `Retry-After`).

## Recorridos

Cada recorrido reproduce lo que hace un usuario o un servicio real, paso a paso, y mide cada
petición por separado (`authorize`, `login`, `mfa_inicio`, `mfa`, `consent`, `token_codigo`…).

| Recorrido | Qué simula | Pasos |
| --- | --- | --- |
| `login` | Usuario sin MFA que entra en una aplicación con BFF (como Gestión) | authorize → login → consent (la primera vez) → canje del código con secreto → userinfo |
| `login_mfa` | Lo mismo con app autenticadora | … → login → `GET /mfa` → `POST /mfa/verify` con TOTP → … |
| `refresco` | El BFF renueva la sesión de un usuario que sigue trabajando | `/token` con `refresh_token` y rotación |
| `introspeccion` | Una API valida un token opaco en cada petición | `/introspect` con secreto de servidor de recursos |
| `portal` | Usuario en su portal | login con cliente público → userinfo → perfil → sesiones |
| `administracion` | Superadministrador en el portal | login → usuarios paginados → búsqueda → aplicaciones → auditoría de la última hora |
| `publico` | Clientes leyendo configuración y claves | descubrimiento y JWKS |

## Perfiles

Las tasas se expresan en múltiplos de **x1**, una estimación generosa de la hora punta real de las
dos constructoras (unas 40 personas entre Gestión, portal y OpenClaw por MCP): por minuto, 4 logins,
2 logins con MFA, 20 renovaciones, 300 introspecciones (5 por segundo), 1 entrada al portal, 1 de
administración y 10 lecturas públicas. Se cambian en [`tests/carga/lib/perfiles.js`](../tests/carga/lib/perfiles.js)
si el uso real cambia; `--escala` multiplica todo sin tocar el fichero.

| Perfil | Duración | Forma | Para qué | Veredicto |
| --- | --- | --- | --- | --- |
| `humo` | ~30 s | Una vez cada recorrido | Que todo funciona antes de cargar | cumple / no cumple |
| `normal` | 10 min | x1 constante | Latencias de referencia del día a día | cumple / no cumple |
| `escalonada` | 18 min | x1, x5, x10, x20, x40, x80 (3 min cada escalón) | Encontrar el punto de saturación | informativo |
| `pico` | ~9 min | x1 → x30 en 20 s, 3 min, vuelta a x1 | Llegada en masa y recuperación | informativo |
| `resistencia` | 60 min | x3 constante | Fugas de memoria, crecimiento de tablas, conexiones | cumple / no cumple |
| `limites` | 2 min | 20/s desde una IP | Que los límites por IP siguen saltando | cumple / no cumple |
| `marketplace` | llegada + 10 min | N personas entran en `--llegada` minutos y siguen renovando | Capacidad para el marketplace STARGOLD (80 el año 1, 2 500 el año 3) | cumple / no cumple |

Todos usan un modelo **abierto** (llegadas a ritmo fijo, `arrival-rate`): si el servidor se frena, las
peticiones se acumulan como con usuarios reales y la latencia lo refleja. Un modelo cerrado (N
usuarios que esperan la respuesta antes de seguir) escondería la saturación.

Objetivos de p95 por paso (ms): authorize 300, login 800, mfa 500, token 400, refresco 300,
userinfo 150, introspección 100, descubrimiento y JWKS 50, portal 300, administración 500-1000. Están
en `OBJETIVOS` de `perfiles.js`. Un ensayo `normal` cumple si todos los pasos están por debajo de su
objetivo, cada recorrido sale bien en el 99 % de los casos y fallan menos del 1 % de las peticiones.

## Paso a paso

### 1. Preparar (una vez por PC)

- Instalar k6 (`winget install k6 --source winget` en Windows) y Node 20 o superior.
- Clonar este repositorio. No hace falta `npm install`.
- Comprobar `ssh infraestructura-ia` y que el reloj del PC está sincronizado (los PC arrancan a la
  vez por hora).

### 2. En el VPS: estado y entorno

```bash
cd ~/auth-server                                  # el checkout de despliegue ya trae deploy/carga
deploy/carga/carga.sh levantar                    # 2 000 usuarios (30 % con TOTP), 20 clientes
```

Antes de medir conviene que **no haya ninguna CI corriendo** (los runners comparten la CPU del
VPS): `scripts/vps-salud.sh` del repositorio infraestructura-ia lo muestra, junto con la limpieza
pendiente. Si `steal` pasa del 10 % durante el ensayo, el resultado no es
comparable: se anota y se repite.

### 3. En cada PC: túnel y datos

```bash
scp infraestructura-ia:carga-auth/actual/datos-k6.json .
ssh -N -L 18094:127.0.0.1:18094 infraestructura-ia     # dejarlo abierto
```

`datos-k6.json` lleva credenciales sintéticas que solo valen en el entorno de carga y desaparecen al
pararlo. Está en `.gitignore`.

### 4. Lanzar

Un PC:

```bash
node tests/carga/ejecutar.mjs --datos datos-k6.json --perfil humo --ensayo 2026-11-20-humo
node tests/carga/ejecutar.mjs --datos datos-k6.json --perfil escalonada --ensayo 2026-11-20-escalonada
```

Varios PC a la vez (ejemplo con 3): el mismo `--ensayo`, `--generadores 3`, un `--generador`
distinto en cada uno y la misma hora de inicio, un par de minutos en el futuro. Cada PC genera un
tercio de la carga con sus propios usuarios e IP.

```bash
# PC 1                                           # PC 2: --generador 2, PC 3: --generador 3
node tests/carga/ejecutar.mjs --datos datos-k6.json --perfil escalonada \
  --ensayo 2026-11-20-escalonada --generadores 3 --generador 1 --inicio 2026-11-20T20:00:00Z
```

Al mismo tiempo, en el VPS, las métricas del servidor (con el mismo nombre de ensayo):

```bash
deploy/carga/carga.sh metricas 2026-11-20-escalonada    # Ctrl+C al terminar
deploy/carga/carga.sh bd 2026-11-20-escalonada          # tablas, estadísticas y errores del log
```

Opciones de `ejecutar.mjs`: `--escala`, `--modo capacidad|realista`, `--duracion` (solo normal y
resistencia), `--emisor` (otra URL), `--sin-ip 1` (no enviar `X-Forwarded-For`).

**Comprobar el generador.** Si k6 avisa de `Insufficient VUs` o hay `dropped_iterations` en el
resumen, el PC no da para la tasa pedida: el ensayo no vale y hay que repartirlo entre más PC. La
CPU del PC debería quedar por debajo del 70 %.

### 5. Registrar

Juntar en un PC la carpeta `tests/carga/resultados/<ensayo>/` de todos los generadores (`gen-1.*`,
`gen-2.*`…) y lo que dejó el VPS en `~/carga-auth/resultados/<ensayo>/` (`servidor.*`):

```bash
scp 'infraestructura-ia:carga-auth/resultados/2026-11-20-escalonada/*' tests/carga/resultados/2026-11-20-escalonada/
node tests/carga/registrar.mjs tests/carga/resultados/2026-11-20-escalonada --nota "tras subir Spring Boot 4.2"
```

`registrar.mjs` calcula los percentiles exactos con todas las peticiones de todos los PC (no se
pueden promediar los p95 de cada PC), la evolución minuto a minuto cruzada con la CPU, la memoria y
las conexiones del servidor, y el primer minuto (o escalón) en que algo se sale de su objetivo.
Escribe `tests/carga/historial/<ensayo>.json` y regenera
[`tests/carga/historial/README.md`](../tests/carga/historial/README.md) con la tabla de todos los
ensayos y la comparación de cada uno con el anterior equivalente (mismo perfil, modo y escala),
marcando con ⚠️ los p95 que empeoran un 20 % o más. El historial se sube al repositorio en un PR.

### 6. Parar

```bash
deploy/carga/carga.sh parar      # borra contenedores, base en memoria y secretos
```

## Varias instancias y perfil del marketplace (P2.12, STARGOLD AS-6)

### Varias instancias

`deploy/carga/carga.sh levantar --instancias N` (de 1 a 8) levanta N instancias de auth-server, cada
una con los `--cpus` y `--memoria` indicados, contra la misma base y detrás de un balanceador nginx
([compose.varias.yaml](../deploy/carga/compose.varias.yaml), [nginx.conf](../deploy/carga/nginx.conf))
en el mismo puerto 127.0.0.1:18094. El balanceador reparte **por turnos y sin afinidad**: un mismo
inicio de sesión pasa por varias instancias (authorize en una, login en otra, canje en una tercera),
que es la forma más exigente de comprobar que sesiones, transacciones de login, límites, códigos y
refresh tokens viven en la base. Cada respuesta lleva `X-Auth-Carga-Instancia` con la instancia que
la sirvió. Sin `--instancias`, o con 1, el entorno es el de siempre y los ensayos siguen siendo
comparables con el historial.

`carga.sh metricas` suma la CPU y la memoria de todas las instancias en `auth_cpu` y `auth_mem_mb`
(así se lee igual que con una) y añade `auth_cpu_max` (la instancia más cargada: si una va al límite
y la otra no, el reparto está desigual) e `instancias`. `carga.sh bd` junta los errores de todas.

Lo que **no** mide este entorno: la caída de una instancia en mitad del ensayo, desplegar una
versión nueva instancia a instancia ni la red entre máquinas distintas. El reparto entre instancias
y la tolerancia a perder un nodo los prueba en cada PR `browser-cluster` (dos nodos con
`scripts/verify_cluster.sh`); aquí se mide la capacidad.

### Perfil del marketplace

Traduce el plan de capacidad del marketplace (ADR 0013 de STARGOLD: unas 80 personas simultáneas
en hora punta el año 1 y 2 500 el año 3) a lo que eso supone para auth-server, con la configuración
de `config/apps/marketplace.json`: BFF confidencial con `client_secret_basic`, access token JWT de
300 s (sus API validan en local con JWKS: no hay introspección) y refresh token de 8 h.

| Tráfico | Durante la llegada (`--llegada`, 10 min por defecto) | Los 10 min siguientes |
| --- | --- | --- |
| Inicios de sesión | N repartidos (5 % con TOTP) | N/60 por minuto (dispositivos nuevos, sesiones caducadas) |
| Renovaciones (`/token` con refresh) | de 0 a N/4 por minuto | N/4 por minuto (cada sesión renueva cada ~4 min) |
| Descubrimiento y JWKS | 10 por minuto | 10 por minuto |

Para N = 2 500: unos 250 logins por minuto durante la llegada y 625 renovaciones por minuto
(~10 por segundo). Cada renovación verifica el secreto del BFF con Argon2 (ver los hallazgos de
abajo), así que se espera que sea este el paso que marque el dimensionamiento. Un `--llegada` menor
(p. ej. 2) simula a todos entrando a la vez tras el cierre de cocina. Criterio de interpretación en
DA-15 de [decisiones-por-defecto.md](plan/decisiones-por-defecto.md).

Veredicto: cumple si todos los pasos medidos están por debajo de su objetivo de p95, cada recorrido
sale bien en el 99 % de los casos y fallan menos del 1 % de las peticiones. El historial distingue
los ensayos por personas e instancias («marketplace 2500 ×2»).

### Ensayo propuesto en el VPS

Cada bloque se ejecuta solo cuando Cons lo pide por escrito en el hilo. Sin CI corriendo (ver arriba).
Un generador basta para los dos perfiles (unas 20 peticiones por segundo en el de 2 500); con
`--usuarios 4000` cada inicio de sesión es de una persona distinta.

```bash
# VPS: copia aparte de main (no se toca el checkout de despliegue), imagen y 1 instancia
git -C ~/auth-server fetch origin
git -C ~/auth-server worktree add --detach ~/carga-auth/fuente origin/main
cd ~/carga-auth/fuente
docker build -f deploy/vps/auth-server.Dockerfile -t auth-server:carga .
CARGA_COMMIT=$(git rev-parse --short HEAD) deploy/carga/carga.sh levantar --imagen auth-server:carga --usuarios 4000 --formato JWT
```

```bash
# VPS: humo y los dos perfiles; generar muestrea el servidor, recoge la base y registra el ensayo
deploy/carga/carga.sh generar --perfil humo --ensayo AAAA-MM-DD-humo-x1
deploy/carga/carga.sh generar --perfil marketplace --simultaneos 80 --ensayo AAAA-MM-DD-mkt80-x1
deploy/carga/carga.sh generar --perfil marketplace --simultaneos 2500 --ensayo AAAA-MM-DD-mkt2500-x1
```

El humo sirve para comprobar que todos los recorridos salen bien (100 %): con una muestra por paso,
su latencia no decide nada, y la introspección y la renovación superan hoy su objetivo por la
verificación Argon2 del secreto de cliente (unos 200 ms cada una; ver los hallazgos). Los ficheros
del historial quedan en `tests/carga/historial/` de la copia `~/carga-auth/fuente`; se copian al PR.

Después, lo mismo con `--instancias 2` (y 3 si 2 no basta para 2 500), registrando cada ensayo, y al terminar
`deploy/carga/carga.sh parar` y `git -C ~/auth-server worktree remove ~/carga-auth/fuente`. El resultado (qué escalón cubre cada configuración y qué recurso se
agota) se publica en la sección «Dimensionamiento para el marketplace» de esta guía.

## Dimensionamiento para el marketplace

Ensayo del **25-11-2026** en el VPS de pruebas (evidencia de **staging**, no de producción). Se paró el
resto de servicios del VPS y se reinició antes de empezar. k6 corrió en el propio VPS (`carga.sh
generar`). Configuración: commit `d68d118`, tokens JWT, 4 000 usuarios sembrados y cada instancia con
2 CPU, 2 GB de memoria y su pool de 10 conexiones; base de datos con 1 CPU. Datos completos en
[el historial](../tests/carga/historial/README.md).

| Escalón | Instancias | Pet./s | Fallos | p95 login | p95 token (código) | p95 renovación | CPU auth máx. | Steal máx. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 80 personas | 1 | 1,2 | 0 % | 690 ms | 626 ms | 622 ms | 231 % | 49 % |
| 2 500 personas | 1 | 8,1 | 28 % | 6,5 s | 1,8 s | 2,9 s | 383 % | 44 % |
| 2 500 personas | 2 | 11,9 | 19 % | 6,9 s | 2,4 s | 2,9 s | 1 014 % | 65 % |
| 2 500 personas | 3 | 16,3 | 14 % | 6,9 s | 2,6 s | 4,3 s | 1 815 % | 64 % |

**Escalón de 80 personas (arranque del marketplace): una instancia basta.** No falló ninguna
petición y todos los recorridos salieron bien, con una carga de CPU media del 21 %. Solo se pasan de
su objetivo los dos pasos de token: p95 de 626 ms (objetivo 400) en el canje del código y de 622 ms
(objetivo 300) en la renovación. Hubo picos de 1,2 a 1,8 s en el minuto en que coincidieron más
peticiones. La CPU de la instancia no llegó a su límite.

**Escalón de 2 500 personas: no se alcanza en este VPS con ninguna configuración.** Cada instancia
más sube el caudal (8,1 → 11,9 → 16,3 peticiones/s) y baja los fallos (28 → 19 → 14 %). Ni con 3
instancias el login baja de 6,9 s de p95. Los fallos son casi todos `503` de degradación
controlada; no se devolvieron `429`.

**Qué se agota, en orden:**

1. **CPU por la autenticación del cliente y el login.**
   - El BFF del marketplace es un cliente confidencial. Cada canje de código y cada renovación
     verifica su secreto con Argon2, de unos 200 ms de CPU.
   - `ClientSecretVerificationGate` admite 4 verificaciones a la vez por instancia y responde `503`
     al resto.
   - Por eso la renovación, que no hace nada más costoso, ya pasa de 300 ms con 80 personas.
   - El login suma la verificación Argon2 de la contraseña y la firma de los tokens.
2. **Cerrojo de sesión de `/authorize`, login y consentimiento.**
   - `JdbcAuthorizationSessionLockManager` mantiene una conexión de base de datos durante toda la
     petición.
   - Admite como máximo 4 cerrojos a la vez por instancia
     (`app.shared-state.session-lock.max-concurrent-locks`, limitado a pool − 2).
   - Quien espera más de 5 s (`wait-timeout`) recibe `503`. Ese es el escalón de ~5 s que aparece en
     el p50 de login, consentimiento y MFA.
3. **Pool de 10 conexiones por instancia** (`AUTH_DB_POOL_MAX_SIZE`).
   - Con 1 y 3 instancias hubo unas 140 peticiones esperando conexión y timeouts de Hikari de 30 s.
   - También hubo errores `500` sueltos y respuestas de 60 s en el balanceador.
4. **El propio VPS.**
   - 8 vCPU compartidas, con un steal del 44 al 65 % bajo carga y una carga media de 25,6 con
     3 instancias.
   - k6 ocupa además 1 CPU del mismo host.
   - Por eso estos números son el techo de **este** VPS, no la capacidad del servidor.

### Segundo ensayo (28-11-2026): caché de P2.20, pool 20 y 9 cerrojos

Mismo VPS y mismo método (servicios parados y VPS reiniciado antes; k6 en el propio VPS). Cambios:
commit `a4f9605` con la caché de secretos de cliente ya verificados (P2.20, TTL 5 min), pool de
**20** conexiones y **9** cerrojos de sesión por instancia. Datos en
[el historial](../tests/carga/historial/README.md).

| Escalón | Instancias | Pet./s | Fallos | `503` | Recorridos OK | p95 login | p95 token (código) | p95 renovación | Steal máx. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 80 personas | 1 | 1,2 | 0 % | 0 | 100 % | 703 ms | 424 ms (626) | 231 ms (622) | 30 % |
| 2 500 personas | 1 | 21,4 (8,1) | 1,6 % (28) | 415 (2 746) | 84–100 % | 7,8 s | 599 ms (1,8 s) | 495 ms (2,9 s) | 52 % |
| 2 500 personas | 2 | 23,7 (11,9) | 0,7 % (19) | 127 (2 739) | 94–98 % | 6,1 s | 394 ms (2,4 s) | 824 ms (2,9 s) | 64 % |
| 2 500 personas | 3 | 25,5 (16,3) | **0 %** (14) | **0** (2 713) | **100 %** | 2,0 s (6,9) | 247 ms (2,6 s) | 303 ms (4,3 s) | 56 % |

Entre paréntesis, el valor del 25-11.

- **La caché de P2.20 quita el cuello de botella del token.** Con 3 instancias, el canje del código
  baja de 2,6 s a 247 ms de p95 y la renovación de 4,3 s a 303 ms. Con 80 personas, la renovación
  ya cumple su objetivo (231 ms frente a 300).
- **Pool y cerrojos más grandes eliminan casi todos los `503`.** Con 3 instancias no hubo ni un
  fallo y salieron bien los 12 498 recorridos. El caudal sube en todos los escalones.
- **Con 2 instancias el pool de 20 todavía se agotó en dos picos** (minutos 5 y 15-16): hubo ~146
  peticiones esperando conexión, `500` sueltos y respuestas cortadas a 60 s en el balanceador.
  Coincidieron con la CPU al máximo y un steal del 64 %.
- **Lo que falta es el login.** Su p95 sigue entre 2 y 8 s. El coste está en verificar la
  contraseña del usuario con Argon2, que **no** se cachea ni se debilita (decisión de Cons). En este
  VPS el proveedor retira entre el 50 y el 64 % de la CPU bajo carga. El veredicto formal sigue
  siendo «no cumple», pero solo por latencia, no por errores.
- El p95 de introspección del humo (382 ms) es una sola petición; no es significativo.

**Recomendación de dimensionamiento:**

- **E1 (hasta ~80 personas simultáneas):** 1 instancia de 2 CPU y 2 GB, pool 20 y 9 cerrojos
  (valores por defecto desde el 28-11) y la base actual. Sin fallos; solo el canje del código queda
  ligeramente por encima de su objetivo (424 ms frente a 400) en los picos.
- **E2 (2 500 personas):**
  - **3 instancias** con pool 20 y 9 cerrojos cada una: sin errores en este VPS. Son 60
    conexiones más las de reserva; caben en `max_connections = 100` de `infra-db` junto a Gestión y
    Residencia, pero con 4 o más instancias hay que subirlo o poner PgBouncer.
  - Para cumplir la latencia del login hace falta **CPU sin steal**: en un host dedicado o con
    generadores fuera del VPS. El siguiente ensayo útil es ese, no otro en este VPS.
  - 2 CPU para la base de datos (llegó al 180-267 %).
- **Ensayo anterior (25-11), sin la caché:** la estimación bruta no salía viable. Si cada login
  costaba ~0,5 s de CPU (contraseña, cliente, firma) y llegaban 2 500 en 10 minutos (~4,2/s, más
  las renovaciones), hacían falta unos 4-5 núcleos libres de steal solo para eso.

### Bloqueo del pool (PERF-02, 08-12-2026)

Evidencia **local** (contenedor de 4 vCPU; auth-server con 2 CPU y 2 GB; base con 1 CPU; k6 en la misma
máquina), perfil `escalonada` (x1, x5, x10, x20, x40, x80 cada 3 min), 4 000 usuarios. Mismo total de
20 conexiones en los dos ensayos.

| | Antes (`jvm-escalonada`, rama del modo nativo) | Después (`perf02-escalonada`) |
| --- | --- | --- |
| x20 | 100 % de fallos desde el minuto 10; CPU ~5-100 % | 2,6-3,7 % de fallos; CPU ~200 % |
| x40 | 100 % de fallos | 0-2,4 % de fallos |
| x80 | 100 % | 3-11 % y luego 99-100 % (CPU al límite) |
| Introspecciones correctas | 15 940 | 79 013 |
| Logins correctos | 209 | 475 |
| Fallos totales | 85,1 % | 34,7 % (casi todos en x80) |
| Memoria máxima | 1 490 MB | 1 643 MB (trabaja más: Argon2) |

- **Causa, vista en un volcado de hilos y en `pg_stat_activity`:** 20 conexiones «idle in
  transaction» tras leer el cliente y 181 hilos esperando conexión en
  `JdbcRateLimitStore.allow` (`REQUIRES_NEW`) llamado desde `ClientAuthenticationService` dentro de la
  transacción de `IntrospectionService`. Cada petición retenía una conexión y esperaba otra.
- **Arreglo:** `IndependentWriteConnections`, un pool propio para esas escrituras. Quien tiene una de
  sus conexiones nunca espera al pool principal, así que el ciclo desaparece.
  `IndependentWriteConnectionsTest` reproduce el bloqueo con un pool de 1 conexión.
- **Ahora manda la CPU** (Argon2 del login y de los secretos de cliente) y aparecen los `429` de los
  límites de abuso, como debe ser. El siguiente paso útil es verificar el secreto del cliente antes de
  abrir la transacción, para no retener una conexión mientras Argon2 calcula.

### Ajuste en el PC de Cons, 09-12-2026

Evidencia **local** en el PC de Cons (AMD Ryzen 9 5900X, 12 núcleos / 24 hilos, 32 GB; Docker Desktop
con WSL 2, 24 CPU y 16 GB). Mismos límites que el VPS: auth-server con 2 CPU y 2 GB, base con 1 CPU;
k6 con 4 CPU en la misma máquina (`CARGA_CPUS_GENERADOR=4`, para que el generador no sea el cuello).
Perfil `escalonada`, 4 000 usuarios, imagen de `d2ba96a` más el pool con mínimo en reposo de esta
rama. Se lanza desde Git Bash con `MSYS_NO_PATHCONV=1` (ver «Desde Windows» más abajo).

«Fallos reales» son `0` (sin respuesta o tiempo agotado), `5xx` y cualquier otro estado inesperado;
los `429` del límite antiabuso son rechazos previstos y se cuentan aparte. CPU en % de un núcleo.

| Ensayo | Configuración (cambio respecto al anterior) | 0 % reales hasta | x20 | x40 | x80 | CPU máx. | Mem. máx. | Conexiones máx. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `pc-01-base` | Valores por defecto: pool 18 (mín. 2) + escrituras 2, cerrojos 9 / 5 s, 4 verificaciones, caché 5 min, heap 60 % | **x10** | 0,84 % (503 introspección) | 1,30 % (503 login/authorize) | 2,2 % + 27,8 % de 429 | 211 % | 1 656 MB | 22 |
| `pc-02-holgura` | Pool 32 + escrituras 4, cerrojos 20 / 10 s, 8 verificaciones | ninguno (x5: 1,05 %) | 1,28 % | 1,31 % | 1,8 % | 217 % | 1 691 MB | 38 |
| `pc-03-cache1h` | Base + caché de secretos 1 h (+ `pg_stat_statements`) | **x20** | 0 % | 1,61 % (503 login/authorize) | 1,8 % | 203 % | 1 639 MB | 22 |
| `pc-04-cerrojos` | Caché 1 h, pool 26 + escrituras 4 (30), cerrojos 18 / 20 s | **x40** | 0 % | 0 % (p95 login 13-19 s) | 0,03 %; OutOfMemoryError | 202 % | 1 675 MB | 31 |
| `pc-05-hilos48` | Como 04 + Tomcat 48 hilos / cola 500 + JFR | x20 | 0 % | 0,14 % (tiempo agotado) | 89,5 % (cola de 60 s) | 209 % | 1 927 MB | 31 |
| `pc-06-heap75` | Como 04 + heap 75 % | **x40** | 0 % | 0 % (p95 login 4-20 s) | 0,01 % (6 de 56 053) | 201 % | 1 977 MB | 32 |
| `pc-07-4cpu` | Como 06 con 4 CPU | **x40** | 0 % | 0 % (p95 login 1,4-2,3 s) | 60 %: Docker mata el contenedor por memoria | 342 % | 1 830 MB | 32 |
| `pc-08-2instancias` | 2 instancias × 2 CPU, como 04 con heap 70 % | **x40** | 0 % (p95 login ~0,4 s) | 0 % (p95 login 6-19 s; la base al 100 %) | 31 % (tiempo agotado) | 307 % (x40) / 407 % | 2 × ~1,8 GB | 62 |

Lo que agota cada escalón, por orden de aparición:

1. **Efecto manada en la caché de secretos (x20, introspección `503`).** Cuando caduca la entrada de un
   cliente (cada 5 min), todas sus peticiones simultáneas fallan la caché a la vez; solo 4 pasan la
   puerta de verificaciones y el resto recibe `503` en el acto (`tryAcquire` sin espera). Con la caché
   de 1 h (máximo permitido) el problema pasa a ocurrir una vez por hora y cliente. Subir la puerta a 8
   empeora: cada Argon2 reserva 64 MB y la JVM se queda sin memoria (`pc-02`).
2. **Cerrojo de sesión (x40, login/authorize/consent `503`).** Con la CPU al 200 %, quien tiene el
   cerrojo tarda más (Argon2) y los demás agotan los 5 s. Con 18 plazas y 20 s de espera no falla
   nada, a cambio de latencia alta cuando la CPU no da más.
3. **Memoria (x80).** Los Argon2 del login no tienen límite de concurrencia: con muchas peticiones a la
   vez, decenas de bloques de 64 MB llenan el heap de 1,2 GB (`OutOfMemoryError`). Con heap del 75 % no
   pasa con 2 CPU, pero con 4 CPU el proceso supera los 2 GB del contenedor y Docker lo mata: el
   heap no debe pasar del 70 % con 2 GB.
4. **Menos hilos no es la solución:** con 48 hilos de Tomcat las peticiones esperan en la cola hasta
   los 60 s de k6 (`pc-05`).
5. **La base (1 CPU) llega al 100 % desde x40** en todos los ensayos: ver abajo, casi todo es el
   límite antiabuso. Con 2 instancias (`pc-08`) es lo que manda: en x40 las instancias usan 307 % de
   400 % de CPU y la base está al 100 %, así que añadir instancias no mejora la latencia hasta
   arreglar ese límite. Ninguna instancia se quedó sin memoria con heap del 70 %.

**Qué consume la base** (`pg_stat_statements` de `pc-03`, todo el ensayo): de ~150 s de ejecución,
~94 s son tres sentencias del alta de un contador nuevo en `JdbcRateLimitStore.prepareBucket`, que se
ejecutan 72 000 veces: `SELECT … FOR UPDATE` sobre una única fila de guarda (52 s, serializa todas
las altas de la instancia y de las demás), `SELECT COUNT(*) FROM auth_rate_limit_bucket` (22 s,
recorre la tabla entera) y `DELETE` de caducados (20 s). El resto de consultas cuestan 0,01-0,03 ms.

**Consultas por petición** (llamadas ÷ peticiones del ensayo; la introspección es el 83 % del tráfico, así que su cifra es fiable; las otras dos se mezclan en las mismas sentencias y son una estimación):

| Petición | Consultas aproximadas | Detalle |
| --- | --- | --- |
| Introspección | ~20 + `BEGIN` + 2 `SHOW TRANSACTION ISOLATION LEVEL` | 2 `EXISTS` y 2 altas de contador (IP y cliente), cliente ×2, token, token de servicio (no existe), familia, concesión, usuario, perfil, roles del usuario (2 consultas, ~1,6 veces), audiencia por nombre (~1,6), audiencias del cliente, aplicación |
| Renovación (`/token` con refresh) | ~25-30 (estimado, no aislado) | lo anterior más escritura del token nuevo, rotación y políticas (MFA, sesión, cliente) |
| Login completo (authorize + login + consent + código + userinfo) | ~60-80 (estimado, no aislado) | políticas por ámbito (MFA, método de login, sesión, intentos), sesión de Spring, estado por aplicación, auditoría |

No hay N+1 de colecciones grandes: las repeticiones son lecturas de configuración casi estática
(cliente, aplicación, audiencias, políticas) que se piden varias veces en la misma petición.

**Perfil de CPU y memoria (JFR, `pc-05`, todo el ensayo):**

| | CPU (muestras) | Memoria asignada |
| --- | --- | --- |
| Argon2 (login y secretos) | 67 % | 46 % |
| Hibernate (incluido lo que llama) | 15 % | 21 % |
| Driver de PostgreSQL y JdbcTemplate | 1,2 % | 2,6 % |
| Firmas y criptografía de tokens | 1,4 % | — |
| Resto (Spring, Tomcat, seguridad, JSON) | 15 % | 30 % |

**¿Pasar de JPA a JDBC?** Hibernate se nota (15 % de la CPU y una quinta parte de la memoria
asignada), pero no es lo que limita: Argon2 pesa cuatro veces más y la base se va en el límite
antiabuso. Reescribir los caminos frecuentes a JDBC directo ahorraría como mucho ~10 % de CPU; antes
compensa, de mayor a menor efecto:

1. Contadores antiabuso sin guarda global: quitar el `FOR UPDATE` + `COUNT(*)` + `DELETE` de cada alta
   (purga periódica en segundo plano y tope aproximado). Libera la mayor parte de la CPU de la base.
2. Límite de concurrencia con espera corta para Argon2 del login (como la puerta de secretos, pero
   esperando en vez de fallar), para que la memoria no dependa del número de peticiones.
3. Verificación de secretos de cliente «una sola vez» por cliente (quien llega mientras otro verifica
   espera ese resultado) y espera breve en la puerta en vez de `503` inmediato.
4. Argon2 fuera de la transacción y del cerrojo de sesión, para no retener conexiones mientras calcula.
5. Caché en memoria, de pocos segundos, de la configuración casi estática (cliente, aplicación,
   audiencias, políticas): elimina más de la mitad de las consultas de cada introspección y la mayor
   parte del coste de Hibernate en ese camino.
6. Solo entonces, si la introspección sigue mandando, una consulta JDBC única (token + concesión +
   usuario) para ese camino.

Las consultas `SHOW TRANSACTION ISOLATION LEVEL` (2-3 por petición) son idas y vueltas evitables:
salen de fijar el aislamiento en cada transacción aunque ya es el del pool.

**Hilos virtuales** (`spring.threads.virtual.enabled`, `CARGA_HILOS_VIRTUALES`): no se ensayaron. Sin
el punto 2, quitar el tope de 200 hilos dejaría entrar más Argon2 a la vez y adelantaría el
`OutOfMemoryError`. Con ese límite, son la opción natural (Java 25 ya no ancla hilos en `synchronized`).
Tampoco se activa `hibernate.connection.provider_disables_autocommit` con `auto-commit=false`: retrasa
la toma de conexión hasta la primera consulta, pero 12 clases escriben con JdbcTemplate fuera de
transacción y perderían sus escrituras.

**Configuración recomendada para una instancia de 2 CPU y 2 GB** (0 % de fallos reales hasta x40,
con latencias altas en x40; capacidad cómoda x20):

| Variable | Valor | Por defecto hoy |
| --- | --- | --- |
| `AUTH_DB_POOL_MAX_SIZE` | `26` | `18` |
| `AUTH_DB_POOL_MIN_IDLE` (nuevo) | `2` | `2` |
| `AUTH_SHARED_STATE_INDEPENDENT_WRITES_POOL_SIZE` | `4` | `2` |
| `AUTH_SHARED_STATE_SESSION_LOCK_MAX_CONCURRENT` | `18` | `9` |
| `AUTH_SHARED_STATE_SESSION_LOCK_WAIT_TIMEOUT` | `20s` | `5s` |
| `AUTH_CLIENT_AUTH_VERIFIED_SECRET_CACHE_TTL` | `1h` | `5m` |
| `AUTH_CLIENT_AUTH_MAX_CONCURRENT_SECRET_VERIFICATIONS` | `4` (no subir) | `4` |
| `JAVA_TOOL_OPTIONS` | `-XX:MaxRAMPercentage=70` | `60` (compose del VPS) |

Son 30 conexiones como máximo por instancia y 3 en reposo. Con 18 cerrojos se rompe la regla
conservadora `cerrojos ≤ (pool − reservadas) / 2` de [OPERATIONS.md](OPERATIONS.md): en los ensayos no
hubo esperas de Hikari en el pool principal, pero conviene vigilar `hikaricp_connections_pending`.
Para pasar de x40 con buena latencia hace falta más CPU: con 4 CPU, x40 va con p95 de login ~2 s.

**Base de datos con `max_connections = 200`** (Cons, 09-12-2026): con los pools en mínimo 2 en reposo,
lo normal son pocas conexiones abiertas; en los ensayos, la base de carga (shared_buffers 256 MB) no
pasó de 610 MB con 38 conexiones. En `infra-db` (1 GB, shared_buffers por defecto 128 MB), 200
conexiones activas a la vez a ~5-10 MB cada una podrían superar el límite: se propone
`mem_limit: 1536m` si los pools sumados de todas las aplicaciones se acercan a 150.

**Desde Windows:** `carga.sh` funciona en Git Bash con `MSYS_NO_PATHCONV=1`, `CARGA_HOME=C:/Users/<usuario>/carga-auth`
y, si Docker Hub limita, `REGISTRO=mirror.gcr.io/library` y `REGISTRO_NGINX=mirror.gcr.io`. El
script usa `pwd -W` para pasar rutas `C:/…` a Docker. Las variables `CARGA_*` de
[deploy/carga/compose.yaml](../deploy/carga/compose.yaml) cambian cada ajuste y quedan en
`servidor.ajustes` del JSON del ensayo.

## Cómo leer los resultados

- **p95 y p99, no la media.** La media esconde a los usuarios que esperan.
- **Saturación.** En la escalonada, el primer escalón donde un paso supera su objetivo o fallan más
  del 1 % de las peticiones. La capacidad útil es el escalón anterior; conviene tener al menos x5 de
  margen sobre x1.
- **Qué recurso se agota.** CPU de auth-server cerca del 200 % (los 2 núcleos asignados) indica
  cálculo (Argon2, firmas); memoria cerca de 2 GB o pausas indican el heap; conexiones de base cerca
  del pool (10) indican espera en la base.
- **Ruido.** Entre dos ensayos iguales hay ±10 %. Una regresión de más del 20 % se repite antes de
  darla por buena; si se confirma, se busca el commit que la introduce comparando versiones.
- **Respuestas 401 bajo carga** en `/token` o `/introspect` no son secretos mal puestos: ver el
  hallazgo de abajo.

## Primeros hallazgos (15 de noviembre de 2026, medición local)

Medido al preparar las herramientas en un contenedor de 4 vCPU con el entorno aislado y los mismos
límites de 2 CPU y 2 GB; no es el VPS, así que las cifras absolutas cambiarán. La conclusión no
depende de la máquina.

1. **El cuello de botella es la verificación Argon2 del secreto de cliente.** Cada petición a `/token`
   o `/introspect` con `client_secret_basic` verifica el secreto con Argon2id (64 MiB, 3 pasadas):
   unos 200 ms de CPU por petición. Con 2 CPU no pasan de unas 8-10 por segundo entre todos los
   clientes. A x1 (5 introspecciones por segundo más renovaciones y logins) el contenedor ya está al
   200 % de CPU, la introspección tiene un p95 de ~800 ms y fallan alrededor del 5 % de las
   peticiones. Sin secretos (descubrimiento, JWKS, userinfo, portal) el p95 se queda por debajo de
   100 ms.
2. **El exceso se rechaza como credenciales incorrectas.** `ClientSecretVerificationGate` admite 4
   verificaciones a la vez y responde a la quinta `401 invalid_client`, no `503` ni `429`. Un cliente
   como Gestión no puede distinguirlo de un secreto mal configurado y no sabe que debe reintentar.
3. **Los límites por cliente quedan por debajo de la capacidad necesaria si se introspecciona en cada
   petición**: 600 introspecciones por minuto (10 por segundo) por cliente.

Propuestas para el proyecto Auth System, que lleva los cambios del servidor:

- Los secretos de cliente son aleatorios y largos, no contraseñas humanas: se pueden verificar con
  HMAC-SHA-256 con pimienta (o recordar durante unos minutos las verificaciones correctas) sin perder
  seguridad. Argon2 sigue teniendo sentido para las contraseñas de usuario.
- Responder al desbordamiento con `503` y `Retry-After`.
- En los servidores de recursos, validar JWT en local con JWKS o guardar en caché el resultado de la
  introspección durante unos segundos.

Tras cualquiera de esos cambios, repetir `normal` y `escalonada` y comparar en el historial.

Nota: la búsqueda de usuarios del portal usa `LIKE` sobre una intercalación no determinista, que solo
admite PostgreSQL 18; con PostgreSQL 16 devuelve 500. El VPS usa 18.6.

## Ficheros

| Fichero | Qué hace |
| --- | --- |
| [deploy/carga/compose.yaml](../deploy/carga/compose.yaml) | Entorno aislado `auth-carga` (puerto 127.0.0.1:18094, red 172.31.250.0/24) |
| [deploy/carga/carga.sh](../deploy/carga/carga.sh) | levantar (con `--instancias`), generar (k6 en el VPS), metricas, bd, parar |
| [deploy/carga/compose.varias.yaml](../deploy/carga/compose.varias.yaml), [nginx.conf](../deploy/carga/nginx.conf) | Varias instancias detrás de un balanceador sin afinidad |
| [tests/carga/preparar.mjs](../tests/carga/preparar.mjs) | Usuarios, TOTP, clientes, clave de firma y secretos sintéticos |
| [tests/carga/escenario.js](../tests/carga/escenario.js) | Guion k6 con los recorridos |
| [tests/carga/lib/](../tests/carga/lib/) | Perfiles y objetivos, flujo OIDC, TOTP y resumen |
| [tests/carga/ejecutar.mjs](../tests/carga/ejecutar.mjs) | Lanza k6 en un PC y guarda peticiones, resumen y datos del equipo |
| [tests/carga/registrar.mjs](../tests/carga/registrar.mjs) | Junta los PC y el servidor y actualiza el historial |
| [tests/carga/historial/](../tests/carga/historial/README.md) | Un JSON por ensayo y la tabla comparativa |
