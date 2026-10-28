# Notas para Claude

- El servidor `infraestructura-ia` (VPS, `auth.construk.es`) es un entorno de **desarrollo y pruebas**, no producción. Los datos son ficticios y se admite tiempo de inactividad.
- Los despliegues con `deploy/vps/desplegar-auth.sh` (y `volver`) están autorizados cuando Cons lo pide. Se entra con `ssh infraestructura-ia`.
- Un solo script por servicio: `desplegar-db.sh`, `desplegar-auth.sh` y, en el repositorio de Gestión, `actualizar.sh`. Ver `docs/OPERATIONS.md`.
- Agrupa los cambios en el menor número de PR posible para no repetir la CI.
- No se publican releases ni se usa GHCR. El repositorio es privado.
