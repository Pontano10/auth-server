# Avance OPS-03: rotación de claves, secretos y material de cifrado (20-10-2026)

Entregado en dos PR (#36 y el de cierre).

## Clave de cifrado (#36)

- Cada valor cifrado indica su clave (`enc:v2:<id>:...`); los anteriores (`enc:v1:`) son de la clave `v1`.
- Las claves anteriores en `AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS` se siguen leyendo hasta recifrar.
- `POST /admin/superadmin/keys/rewrap` recifra las claves de firma en una transacción. Si una no se puede
  abrir, no cambia nada y responde 409 con su `kid`, sin contenido.
- Readiness pasa a DOWN si la clave de firma activa no se puede abrir (clave equivocada, falta la anterior
  o acceso denegado al gestor de secretos). Una configuración mal formada impide arrancar.
- Secretos desde ficheros (`AUTH_SECRETS_DIR`, por defecto `/run/secrets/`), como los escriben
  Docker/Kubernetes secrets o un agente de Vault.

## Clave de firma (cierre)

- Al activar una clave, la anterior guarda `deactivated_at` y sigue publicada.
- No se puede despublicar antes de `deactivated_at` + la vida más larga de un token firmado de cualquier
  cliente + 60 s (409). `GET /admin/superadmin/keys` muestra `retirableAt`.
- Las claves ya inactivas al migrar empiezan su ventana en ese momento.

## Fuera de esta tarea

- Ensayar en staging una rotación real y una restauración (OPS-05).
- La auditoría es solo de inserción en la base (OPS-02), pero no se afirma inmutabilidad sin un anclaje
  externo.
