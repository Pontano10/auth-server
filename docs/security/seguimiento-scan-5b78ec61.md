# Seguimiento del análisis 5b78ec61

El análisis original corresponde a `ca38594` y tuvo cobertura parcial. Esta revisión parte de
`ab9372b` e incorpora las correcciones de la rama `codex/cierre-hallazgos-auth`. Los estados de
esta tabla describen la evidencia de código y pruebas. Los diez registros del análisis original
siguen abiertos en el workbench.

| Hallazgo | Corrección y evidencia | Criterio pendiente |
| --- | --- | --- |
| Bloqueo por fallos anónimos | Contraseña y código de correo registran el fallo sin mutar el bloqueo. La cuota de contraseña usa usuario, cliente validado e IP. `AccountSecurityCoverageTest`, `AuthenticationFiltersTest`, `AdminApiIntegrationTest` y `EmailLoginTest`. | Incorporar el commit al flujo de publicación. |
| Asignación de audiencias sin reautenticación | Las cuatro variantes de la API delegan en `PrivilegedStepUp`. La prueba administrativa cubre denegación y el ciclo válido. | Incorporar el commit al flujo de publicación. |
| Invitaciones con rol sin reautenticación | La creación con rol exige prueba reciente dentro de la transacción y el correo se envía después. `InvitationTest` cubre el flujo de invitación. | Incorporar el commit al flujo de publicación. |
| Cambio administrativo de contraseña sin reautenticación | Tanto el cambio dedicado como el aprovisionamiento administrativo exigen prueba reciente. `AdminApiIntegrationTest` cubre la denegación en ambas rutas. | Incorporar el commit al flujo de publicación. |
| Saturación del buzón con códigos de acceso | La cuota cuenta todas las emisiones recientes de la cuenta bajo el bloqueo de usuario. `EmailLoginTest` cubre el límite tras cancelar códigos y el acceso con un código válido. | Incorporar el commit al flujo de publicación. |
| Cliente sin aplicación gestionable por administrador delegado | Lectura y edición exigen el permiso de gestión global para clientes sin aplicación. | Incorporar el commit al flujo de publicación. |
| Superusuario PostgreSQL en staging | El bootstrap y el rol de ejecución se separan en la plantilla. El rol de ejecución carece de superusuario y de privilegios de creación en el esquema. | En volúmenes existentes, migrar el rol y comprobar permisos y conexión en staging antes de retirar credenciales antiguas. |
| Cuota compartida por clientes del VPS | Compose permite suministrar la IP exacta del proxy inmediato, con confianza deshabilitada por defecto. | Observar el peer real desde Tomcat, configurar la expresión exacta y comprobar las IP de origen y que se ignoran cabeceras de un origen no confiable. |
| Renovación BFF simultánea | Dos controladores con almacenes y gestores de bloqueo distintos comparten PostgreSQL. `SharedStateJdbcTest` comprueba que solo se renueva una vez y ambos reutilizan el resultado. | Confirmar con dos procesos desplegados y un proveedor de identidad real. |
| Políticas de endpoint sin reautenticación | Alta, edición, borrado y cambios de roles exigen prueba reciente. `AdminApiIntegrationTest` comprueba la denegación y el ciclo válido. | Incorporar el commit al flujo de publicación. |
