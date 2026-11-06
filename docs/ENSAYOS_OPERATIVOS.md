# Ensayos operativos (OPS-01, OPS-02, CONS-01)

Guion para generar la evidencia que pide la [hoja de ruta](HOJA_DE_RUTA.md). Los ensayos se lanzan desde la VPS de pruebas y deben conservar el informe resultante; ninguno toca los datos de producción.

## OPS-01 — Recuperación cronometrada (RTO 30 min, RPO 24 h)

1. Anota la hora de «declaración de indisponibilidad».
2. En la VPS: `deploy/vps/ensayar-recuperacion.sh informe.txt`. Comprueba la edad de la última copia (RPO), arranca un PostgreSQL desechable, restaura `auth` y `consgest` y comprueba tablas, filas y clave de firma activa; imprime el tiempo de cada fase.
3. Fase de aplicación (manual): levanta auth-server contra la restauración con los secretos de la copia externa (Restic) y anota la hora en que `/actuator/health` devuelve `UP` y un login de prueba funciona.
4. Resultado = hora de `UP` − hora de declaración. Guarda el informe y las desviaciones aquí o en `history/`.

Cierre: RTO ≤ 30 min y copia ≤ 24 h, o Cons registra objetivos revisados.

## OPS-02 — Actualización, migración y rollback

1. Copia previa: `deploy/vps/respaldar.sh db`.
2. Despliega la versión nueva con `desplegar-auth.sh` en el entorno de pruebas, con sesiones activas y una sesión revocada de antemano.
3. Comprueba: migraciones aplicadas, health, las sesiones válidas siguen siendo válidas y la revocada **no** reaparece.
4. Ejecuta `volver` y repite las comprobaciones. Anota qué migraciones no admiten rollback directo (las que solo añaden columnas nulas, como `2026-11-05_app_password_rules.sql`, son compatibles hacia atrás).

## CONS-01 — Validación real con ConsGest

Casos a registrar (versión, configuración sin secretos, resultado): login con y sin MFA, llamada MCP desde el DM permitido de Telegram tras la corrección de audiencia, renovación con refresh, logout y back-channel, caducidad, revocación y rechazo de token revocado. El repositorio de ConsGest queda fuera del alcance de este proyecto: las comprobaciones de ese lado (y CONS-02, despliegue y credenciales) las verifica Cons o su proyecto de Gestión.
