// Interface language of the hosted pages. The pages are written in Spanish; English is a
// dictionary keyed by the exact Spanish text. Order of precedence: the person's own choice
// (?lang=es|en or the toggle, remembered in this browser), the application's default language
// (branding), and the browser language: Spanish for Spanish browsers, English for any other. Only exact matches are replaced, so
// brand names and server-provided text are never altered, and everything is set via text nodes.
(function () {
    'use strict';
    var EN = {
        // Common
        'Cancelar': 'Cancel', 'Continuar': 'Continue', 'Confirmar': 'Confirm', 'Código': 'Code',
        'Nombre de usuario': 'Username', 'Nombre de usuario o correo': 'Username or email',
        'Nombre y apellidos (opcional)': 'Full name (optional)',
        'Nombre visible en tu perfil, independiente del nombre de usuario.': 'The name shown on your profile, separate from your username.',
        'Para iniciar sesión. Entre 3 y 64 caracteres: letras sin tildes, números, punto, guion y guion bajo.': 'For signing in. Between 3 and 64 characters: unaccented letters, numbers, dots, hyphens and underscores.',
        'El nombre y apellidos no puede superar los 100 caracteres ni contener caracteres de control.': 'The full name must be at most 100 characters and contain no control characters.',
        'Usuario': 'Username', 'Contraseña': 'Password', 'Rechazar': 'Decline', 'Aceptar': 'Accept',
        '(obligatorio)': '(required)', 'Privacidad': 'Privacy', 'Nombre': 'Name',
        // Login
        'Iniciar sesión': 'Sign in', 'Introduce tus credenciales para continuar.': 'Enter your credentials to continue.',
        'Entrar': 'Sign in', 'Entrar con passkey': 'Sign in with a passkey', 'Elige una cuenta': 'Choose an account',
        'Usar otra cuenta': 'Use another account', 'Sesión iniciada': 'Signed in', 'Pide la contraseña': 'Password needed',
        'Quitar de este navegador': 'Remove from this browser',
        'No se ha podido continuar. Inténtalo de nuevo o usa tu contraseña.': 'Could not continue. Try again or use your password.', 'He olvidado mi contraseña': 'I forgot my password',
        'Recordar mi usuario en este navegador': 'Remember my username in this browser',
        'Mostrar u ocultar contraseña': 'Show or hide password', 'tu.usuario': 'your.username',
        'Usuario o contraseña incorrectos.': 'Incorrect username or password.',
        'Tu contraseña se ha actualizado. Vuelve a iniciar sesión.': 'Your password has been updated. Sign in again.',
        'La solicitud ha caducado o no es válida. Inicia el acceso desde tu aplicación.': 'The request has expired or is not valid. Start the sign-in from your application.',
        'Tu cuenta ha sido bloqueada temporalmente por motivos de seguridad.': 'Your account has been temporarily locked for security reasons.',
        'Se han detectado demasiados intentos fallidos en tus aplicaciones. Tu cuenta está bloqueada temporalmente en todas ellas.': 'Too many failed attempts were detected in your applications. Your account is temporarily locked in all of them.',
        'Tu cuenta ha sido bloqueada temporalmente.': 'Your account has been temporarily locked.',
        'Esta aplicación no acepta el código por correo como segundo paso y tu cuenta aún no tiene app autenticadora ni llave de acceso. Pide al administrador de la aplicación que te dé un código de recuperación o que te permita entrar con el correo una vez; después configura una app autenticadora o una llave de acceso desde tu cuenta.': 'This application does not accept the emailed code as a second step and your account has no authenticator app or passkey yet. Ask the application administrator for a recovery code or to let you sign in with the email code once; then set up an authenticator app or a passkey from your account.',
        ' Contacta con ': ' Contact ',
        'No se ha podido entrar con la passkey. Usa tu contraseña o inténtalo de nuevo.': 'Could not sign in with the passkey. Use your password or try again.',
        'Entrar con un código por correo': 'Sign in with an email code', 'Usuario o correo': 'Username or email',
        'Enviar código': 'Send code', 'Verificar código': 'Verify code', 'Código recibido por correo': 'Code received by email',
        'Indica tu usuario o tu correo.': 'Enter your username or email.',
        'Si la cuenta puede entrar con código, te lo hemos enviado por correo. Caduca en 10 minutos.': 'If the account can sign in with a code, we have emailed it to you. It expires in 10 minutes.',
        'Demasiados intentos. Espera un minuto.': 'Too many attempts. Wait a minute.',
        'No se ha podido enviar el código. Inténtalo de nuevo.': 'The code could not be sent. Try again.',
        'El código no es correcto o ha caducado.': 'The code is not correct or has expired.',
        'Otras formas de entrar': 'Other ways to sign in',
        'Esta aplicación no permite entrar con contraseña. Usa uno de los otros métodos.': 'This application does not allow signing in with a password. Use one of the other methods.',
        'Entrar con': 'Sign in with', 'No se ha podido iniciar el acceso con ese proveedor.': 'Could not start sign-in with that provider.',
        'No se ha podido entrar con ese proveedor. Usa tu método habitual.': 'Could not sign in with that provider. Use your usual method.',
        'Cuentas vinculadas': 'Linked accounts', 'Vinculadas': 'Linked', 'Vincular otra': 'Link another', 'Desvincular': 'Unlink', 'Vincular': 'Link',
        'Vincula una cuenta de otro proveedor para entrar con ella. Solo hace falta hacerlo una vez, con la sesión que tienes ahora.': 'Link an account from another provider to sign in with it. You only need to do it once, with your current session.',
        'Vuelve a iniciar sesión para vincular una cuenta.': 'Sign in again to link an account.',
        'No se ha podido completar la operación.': 'The operation could not be completed.',
        'Inicia sesión para ver tus cuentas vinculadas.': 'Sign in to see your linked accounts.',
        'Todavía no tienes cuentas vinculadas.': 'You have no linked accounts yet.',
        'Cuenta desvinculada.': 'Account unlinked.', 'Cuenta vinculada.': 'Account linked.',
        'No se ha podido vincular esa cuenta.': 'That account could not be linked.',
        'Se ha cancelado la verificación con la passkey.': 'Passkey verification was cancelled.',
        // Logged out
        'Sesión cerrada': 'Signed out',
        'Has cerrado sesión en todas las aplicaciones conectadas. Puedes cerrar esta pestaña.': 'You have signed out of all connected applications. You can close this tab.',
        'Volver a iniciar sesión': 'Sign in again',
        'Cerrar sesión': 'Sign out',
        'Se cerrará la sesión en este servidor de autenticación y en las aplicaciones conectadas.': 'You will be signed out of this authentication server and the connected applications.',
        // MFA
        'Verificación en dos pasos': 'Two-step verification',
        'Introduce el código recibido por correo o el valor de tu tarjeta de coordenadas.': 'Enter the code received by email or the value from your coordinate card.',
        'Hemos solicitado el envío de un código de 6 dígitos a': 'We have requested a 6-digit code to be sent to',
        '. Introduce el código cuando lo recibas:': '. Enter the code when you receive it:',
        'Introduce el': 'Enter the', 'código de 6 dígitos': '6-digit code', 'que muestra para esta cuenta.': 'it shows for this account.',
        'Abre tu app autenticadora e introduce el': 'Open your authenticator app and enter the',
        'valor': 'value', 'de la casilla': 'of cell', 'de tu tarjeta de coordenadas.': 'on your coordinate card.',
        'Código (6 dígitos)': 'Code (6 digits)', 'Valor de la casilla': 'Cell value',
        'Reenviar / nuevo reto': 'Resend / new challenge',
        'Usa un reto vigente. Los intentos están limitados; reenviar invalida el reto anterior.': 'Use a current challenge. Attempts are limited; resending invalidates the previous challenge.',
        'He perdido el factor: usar un código de respaldo': 'I lost my factor: use a backup code',
        'Código de respaldo': 'Backup code', 'Usar respaldo': 'Use backup code',
        'Necesitas un código guardado previamente. No sirve el código de correo ni la credencial para cambiar la contraseña.': 'You need a code saved beforehand. The email code or the credential to change your password will not work.',
        'Código incorrecto o caducado. Inténtalo de nuevo.': 'Incorrect or expired code. Try again.',
        'Caduca en ': 'Expires in ', 'Caducidad no válida': 'Invalid expiry', 'Reto no disponible': 'Challenge unavailable',
        'Solicitud no válida': 'Invalid request',
        'Demasiadas solicitudes. Espera antes de solicitar otro reto; no se reenvía automáticamente.': 'Too many requests. Wait before requesting another challenge; it is not resent automatically.',
        'El respaldo no es válido, ya se utilizó, ha caducado o su uso está bloqueado. Usa otro respaldo vigente o solicita recuperación al administrador por un canal conocido.': 'The backup code is not valid, was already used, has expired or is blocked. Use another current backup code or ask the administrator for recovery through a known channel.',
        'No se pudo obtener el reto. Reintenta o inicia el acceso desde tu aplicación.': 'Could not get the challenge. Retry or start the sign-in from your application.',
        'Reto caducado. Solicita un reto nuevo o usa un respaldo vigente.': 'Challenge expired. Request a new one or use a current backup code.',
        'Confirma que eres tú con uno de tus métodos de verificación.': 'Confirm it is you with one of your verification methods.',
        'Paso {paso} de {total}.': 'Step {paso} of {total}.', 'Esta aplicación pide varios factores, uno detrás de otro.': 'This application asks for several factors, one after another.',
        'Usar otro método': 'Use another method', 'Elige cómo verificar este paso': 'Choose how to verify this step',
        'Cambiar de método': 'Switch method', 'App autenticadora': 'Authenticator app', 'Código por correo': 'Email code',
        'Tarjeta de coordenadas': 'Coordinate card', 'Passkey, biometría o llave de seguridad': 'Passkey, biometrics or security key',
        'nivel bajo': 'low level', 'nivel medio': 'medium level', 'nivel alto': 'high level',
        'Tu cuenta no tiene configurado ninguno de los métodos de verificación que acepta esta aplicación. Pide al administrador de la aplicación un código de recuperación o que te permita entrar una vez con otro método; después configura un método aceptado (por ejemplo, una app autenticadora o una passkey) desde tu cuenta.': 'Your account has none of the verification methods this application accepts set up. Ask the application administrator for a recovery code or to let you sign in once with another method; then set up an accepted method (for example, an authenticator app or a passkey) from your account.',
        // Passkey login
        'Verificar con passkey': 'Verify with a passkey', 'Usar passkey': 'Use passkey',
        'Usa una passkey inscrita para completar la verificación en dos pasos.': 'Use a registered passkey to complete the two-step verification.',
        'He perdido mis passkeys': 'I lost my passkeys', 'Código de recuperación': 'Recovery code',
        'Iniciar recuperación': 'Start recovery', 'Cancelar y volver': 'Cancel and go back',
        'Usa un código de recuperación guardado. Solo permite sustituir tus passkeys; después tendrás que autenticarte con la nueva. Se revocarán todas las anteriores y el lote de códigos.': 'Use a saved recovery code. It only lets you replace your passkeys; afterwards you will have to sign in with the new one. All previous ones and the code batch will be revoked.',
        // Password
        'Cambiar contraseña': 'Change password', 'Actualizar contraseña': 'Update password',
        'Actualiza tu contraseña para seguir usando la cuenta.': 'Update your password to keep using your account.',
        'Contraseña actual': 'Current password', 'Nueva contraseña': 'New password',
        'Repite la nueva contraseña': 'Repeat the new password', 'Generar contraseña segura': 'Generate a strong password',
        'La contraseña actual no es correcta.': 'The current password is not correct.',
        'Las contraseñas nuevas no coinciden.': 'The new passwords do not match.',
        'La nueva contraseña debe incluir al menos un número.': 'The new password must include at least one digit.',
        'La nueva contraseña debe incluir al menos un símbolo.': 'The new password must include at least one symbol.',
        'La nueva contraseña debe incluir al menos una mayúscula.': 'The new password must include at least one uppercase letter.',
        'La nueva contraseña debe incluir al menos una minúscula.': 'The new password must include at least one lowercase letter.',
        'La nueva contraseña debe tener al menos ': 'The new password must have at least ',
        'La nueva contraseña no puede exceder ': 'The new password cannot exceed ',
        'La nueva contraseña no cumple la política (posible reutilización o complejidad insuficiente).': 'The new password does not meet the policy (possible reuse or insufficient complexity).',
        'Sesión no válida. Vuelve a iniciar sesión.': 'Invalid session. Sign in again.',
        'Tu contraseña ha expirado. Debes establecer una nueva para continuar.': 'Your password has expired. You must set a new one to continue.',
        // Recovery
        'Recuperar contraseña': 'Recover password', 'Solicitar recuperación': 'Request recovery',
        'Utiliza el correo que ya verificaste en tu perfil. Tus factores MFA se mantienen.': 'Use the email you already verified in your profile. Your MFA factors are kept.',
        'Si no tienes acceso al correo verificado o no recuerdas tu usuario, contacta con el administrador por un canal conocido.': 'If you cannot access the verified email or do not remember your username, contact the administrator through a known channel.',
        'Volver al inicio de sesión': 'Back to sign in', 'Establecer una contraseña nueva': 'Set a new password',
        'Credencial recibida por correo': 'Credential received by email', 'Repetir nueva contraseña': 'Repeat the new password',
        'Restablecer contraseña': 'Reset password', 'Recargar página': 'Reload page',
        'Al confirmar se cierran todas las sesiones anteriores. Vuelve a entrar con tu contraseña nueva y tus factores habituales.': 'Confirming signs you out of all previous sessions. Sign in again with your new password and your usual factors.',
        'Procesando la solicitud…': 'Processing the request…', 'Resultado no confirmado': 'Result not confirmed',
        'Introduce un nombre de usuario válido.': 'Enter a valid username.',
        'Abre tu aplicación para iniciar sesión.': 'Open your application to sign in.',
        'Contraseña restablecida. Vuelve a iniciar sesión y completa tus factores habituales.': 'Password reset. Sign in again and complete your usual factors.',
        'Código rellenado desde el correo. Elige tu contraseña nueva y confirma con «Restablecer contraseña».': 'Code filled in from the email. Choose your new password and confirm with “Reset password”.',
        'Demasiadas solicitudes. Espera al menos un minuto antes de volver a intentarlo.': 'Too many requests. Wait at least a minute before trying again.',
        'Si la cuenta permite recuperación, recibirás instrucciones en su correo verificado. Revisa también correo no deseado. Solicitarlo no cambia tu contraseña.': 'If the account allows recovery, you will receive instructions at its verified email. Check your spam folder too. Requesting it does not change your password.',
        'La contraseña no cumple la política, se ha utilizado antes o las dos copias no coinciden. La credencial correcta sigue disponible hasta su caducidad.': 'The password does not meet the policy, was used before, or the two copies do not match. The correct credential remains available until it expires.',
        'La credencial no es válida o ya no está disponible. Solicita otra si ha caducado.': 'The credential is not valid or is no longer available. Request another one if it has expired.',
        'La página ha caducado o no se pudo validar su protección. Recarga la página antes de volver a enviar.': 'The page has expired or its protection could not be validated. Reload the page before submitting again.',
        'No se pudo confirmar el resultado. No se reenviará automáticamente. Antes de repetir, comprueba si ya puedes iniciar sesión o solicita una credencial nueva.': 'The result could not be confirmed. It will not be resent automatically. Before repeating, check whether you can already sign in or request a new credential.',
        // Consent
        'Conceder permisos': 'Grant permissions', 'Permisos solicitados': 'Requested permissions',
        'La aplicación cliente solicita acceso a los siguientes ámbitos y datos:': 'The client application requests access to the following scopes and data:',
        'Claims solicitados expresamente': 'Explicitly requested claims',
        'Este cliente no solicita scopes adicionales.': 'This client does not request additional scopes.',
        'No se solicitan claims adicionales al scope.': 'No additional claims are requested for the scope.',
        'No se pudo cargar la información de consentimiento.': 'Could not load the consent information.',
        'No autorizado o sin contexto de consentimiento': 'Not authorized or no consent context',
        // Group chooser (P2.22)
        'Elige con qué grupo entrar': 'Choose the group to sign in with', 'Grupo': 'Group',
        'Perteneces a varios grupos. La aplicación trabajará con los datos del que elijas y podrás cambiarlo después desde la propia aplicación.': 'You belong to several groups. The application will work with the data of the one you choose, and you can change it later from the application itself.',
        'No perteneces a ningún grupo activo. Pide acceso a quien administra la aplicación.': 'You do not belong to any active group. Ask the application administrator for access.',
        'No se pudieron cargar tus grupos. Vuelve a iniciar el acceso desde la aplicación.': 'Your groups could not be loaded. Start the sign-in again from the application.',
        // Invitation
        'Ese usuario no es válido o ya existe. Prueba con otro.': 'That username is not valid or already exists. Try another one.',
        'La contraseña no cumple los requisitos o aparece en filtraciones públicas. Elige otra.': 'The password does not meet the requirements or appears in public breaches. Choose another one.',
        'No se pudo crear la cuenta. Abre de nuevo el enlace del correo e inténtalo otra vez.': 'The account could not be created. Open the email link again and retry.',
        'Al menos {n} caracteres': 'At least {n} characters', 'Una mayúscula': 'An uppercase letter', 'Una minúscula': 'A lowercase letter',
        'Un número': 'A number', 'Un símbolo': 'A symbol', 'Mostrar las contraseñas': 'Show the passwords',
        'La contraseña todavía no cumple todos los requisitos.': 'The password does not meet all the requirements yet.',
        'Las dos contraseñas no coinciden.': 'The two passwords do not match.', 'Creando la cuenta…': 'Creating the account…',
        'Revisa el nombre de usuario.': 'Check the username.', 'Revisa la contraseña.': 'Check the password.',
        'Demasiados intentos. Espera un minuto y vuelve a pulsar «Crear cuenta».': 'Too many attempts. Wait a minute and press “Create account” again.',
        'No se pudo enviar el formulario. Vuelve a pulsar «Crear cuenta»; si sigue fallando, abre de nuevo el enlace del correo.': 'The form could not be sent. Press “Create account” again; if it keeps failing, open the email link again.',
        'No hay conexión con el servidor. Comprueba la red y vuelve a pulsar «Crear cuenta».': 'The server cannot be reached. Check the network and press “Create account” again.',
        'Crear cuenta': 'Create account', 'Crear mi cuenta': 'Create my account', 'Repetir contraseña': 'Repeat password',
        'Ir al inicio de sesión': 'Go to sign in',
        'Te han invitado. Elige tu nombre de usuario y una contraseña; tu correo queda verificado al usar este enlace.': 'You have been invited. Choose a username and a password; your email is verified by using this link.',
        'Letras, números, punto, guion y guion bajo.': 'Letters, numbers, dot, hyphen and underscore.',
        'Cuenta creada. Ya puedes iniciar sesión.': 'Account created. You can now sign in.',
        'Cuenta creada': 'Account created',
        'Acceso aceptado': 'Access accepted',
        'Vuelve a tu aplicación e inicia sesión con la cuenta que acabas de crear.': 'Go back to your app and sign in with the account you just created.',
        'Vuelve a tu aplicación e inicia sesión con tu cuenta habitual.': 'Go back to your app and sign in with your existing account.',
        'Abrir el portal de cuenta': 'Open the account portal',
        'Volver a la aplicación': 'Back to the app',
        // Invitation for an address that already has an account (P2.29)
        'Aceptar el acceso': 'Accept the access', 'Aceptando el acceso…': 'Accepting the access…',
        'Ya tienes una cuenta con este correo. Acepta el acceso y entra después con tu usuario y tu contraseña de siempre.': 'You already have an account with this email. Accept the access, then sign in with your usual username and password.',
        'Acceso aceptado. Ya puedes iniciar sesión.': 'Access accepted. You can now sign in.',
        'Demasiados intentos. Espera un minuto y vuelve a pulsar «Aceptar el acceso».': 'Too many attempts. Wait a minute and press “Accept the access” again.',
        'No se pudo aceptar el acceso. Vuelve a pulsar «Aceptar el acceso»; si sigue fallando, abre de nuevo el enlace del correo.': 'The access could not be accepted. Press “Accept the access” again; if it keeps failing, open the email link again.',
        'No hay conexión con el servidor. Comprueba la red y vuelve a pulsar «Aceptar el acceso».': 'The server cannot be reached. Check the network and press “Accept the access” again.',
        // Open registration (P2.13)
        'Correo electrónico': 'Email address', 'Acepto los términos': 'I accept the terms', 'Leer los términos': 'Read the terms',
        'Enviar enlace': 'Send link', 'No rellenar': 'Leave empty', 'Requisitos de la contraseña': 'Password requirements',
        'Elige tu nombre de usuario y una contraseña. Tu correo queda verificado al usar este enlace.': 'Choose your username and a password. Your email is verified by using this link.',
        'Te enviaremos un enlace para confirmar tu correo. Después elegirás usuario y contraseña.': 'We will send you a link to confirm your email. Then you will choose a username and password.',
        'Demasiados intentos. Vuelve a intentarlo en unos minutos.': 'Too many attempts. Try again in a few minutes.',
        'Cuenta creada. Vuelve a tu aplicación e inicia sesión con tu usuario y contraseña.': 'Account created. Go back to your application and sign in with your username and password.',
        'Cuenta creada. Te llevamos de vuelta a tu aplicación…': 'Account created. Taking you back to your application…',
        'Continuar a tu aplicación': 'Continue to your application',
        'El enlace no es válido, ya se usó o ha caducado. Pide uno nuevo desde el inicio de sesión.': 'The link is not valid, was already used or has expired. Ask for a new one from the sign-in page.',
        'No se pudo enviar el formulario. Inténtalo de nuevo.': 'The form could not be sent. Try again.',
        'No hay conexión con el servidor. Comprueba la red e inténtalo de nuevo.': 'The server cannot be reached. Check the network and try again.',
        'Para crear una cuenta, empieza desde la aplicación a la que quieres entrar.': 'To create an account, start from the application you want to sign in to.',
        'El registro no está disponible para esta aplicación.': 'Registration is not available for this application.',
        'Debes aceptar los términos para continuar.': 'You must accept the terms to continue.',
        'Si el correo es válido, te hemos enviado un enlace. Caduca en 24 horas. Revisa también el correo no deseado.': 'If the address is valid, we have sent you a link. It expires in 24 hours. Check your spam folder too.',
        'Revisa el formulario.': 'Check the form.', 'Introduce un correo electrónico válido.': 'Enter a valid email address.',
        'Enviando…': 'Sending…', 'Cargando…': 'Loading…', 'cumplido': 'met', 'pendiente': 'pending',
        '(se abre en una pestaña nueva)': '(opens in a new tab)',
        'El enlace no es válido, ya se usó o ha caducado. Pide una invitación nueva.': 'The link is not valid, was already used or has expired. Ask for a new invitation.',
        'Ese usuario no es válido o ya existe. Abre de nuevo el enlace del correo y prueba con otro.': 'That username is not valid or already exists. Open the email link again and try another one.',
        'La contraseña no cumple la política o las dos no coinciden. Abre de nuevo el enlace del correo e inténtalo otra vez.': 'The password does not meet the policy or the two do not match. Open the email link again and try once more.',
        // Device
        'Conectar un dispositivo': 'Connect a device', 'Escribe el código que aparece en tu dispositivo.': 'Enter the code shown on your device.',
        'Continuar y autorizar': 'Continue and authorize', 'El dispositivo con cliente': 'The device with client',
        'pide acceso a tu cuenta.': 'is requesting access to your account.', 'Permisos:': 'Permissions:',
        'Solicitado desde la red': 'Requested from network',
        '. Continúa solo si has iniciado tú esta acción en tu dispositivo.': '. Continue only if you started this action on your device.',
        'El código no es válido o ha caducado. Vuelve a pedirlo en tu dispositivo.': 'The code is not valid or has expired. Request it again on your device.',
        'Has rechazado la conexión. Puedes cerrar esta página.': 'You declined the connection. You can close this page.',
        'Listo. Ya puedes volver a tu dispositivo.': 'Done. You can go back to your device now.',
        // Passkey management and recovery
        'Mis passkeys': 'My passkeys', 'Inscribir passkey': 'Register passkey', 'Inscribir una passkey': 'Register a passkey',
        'Credenciales inscritas': 'Registered credentials', 'Actualizar lista': 'Refresh list',
        'Verificar mi passkey para gestionar': 'Verify my passkey to manage them',
        'Exigir passkeys como segundo factor de mi cuenta': 'Require passkeys as the second factor of my account',
        'El alta y la retirada requieren contraseña reciente y, si ya tienes factores, MFA reciente. Ambas operaciones cierran tus sesiones y accesos.': 'Registering and removing require a recent password and, if you already have factors, recent MFA. Both operations sign you out of your sessions and access.',
        'Si necesitas reautenticarte, vuelve al portal y pulsa «Volver a autenticarme».': 'If you need to sign in again, go back to the portal and press “Sign in again”.',
        'Recuperar passkeys': 'Recover passkeys', 'Sustituir mis passkeys': 'Replace my passkeys',
        'Tienes cinco minutos para registrar una nueva passkey con verificación de usuario. Sustituirá todas las anteriores, invalidará los códigos de recuperación y cerrará tus sesiones. Después, vuelve al portal para autenticarte con ella.': 'You have five minutes to register a new passkey with user verification. It will replace all previous ones, invalidate the recovery codes and sign you out. Afterwards, go back to the portal to sign in with it.',
        'Todavía no tienes passkeys inscritas.': 'You have no registered passkeys yet.',
        'admite sincronización': 'supports syncing',
        '¿Retirar esta passkey y cerrar tus sesiones?': 'Remove this passkey and sign you out of your sessions?',
        'Continuación no válida': 'Invalid continuation',
        'Espera unos segundos antes de solicitar otro reto.': 'Wait a few seconds before requesting another challenge.',
        'Este autenticador ya tiene una passkey inscrita. Usa otra llave o dispositivo.': 'This authenticator already has a registered passkey. Use another key or device.',
        'Este navegador no dispone de WebAuthn en un contexto seguro.': 'This browser does not provide WebAuthn in a secure context.',
        'Inscribe otra passkey antes de retirar la última requerida.': 'Register another passkey before removing the last required one.',
        'La ceremonia se ha cancelado o ha caducado. Puedes iniciar otra.': 'The ceremony was cancelled or has expired. You can start another one.',
        'Las passkeys no están habilitadas en este servidor.': 'Passkeys are not enabled on this server.',
        'No se ha podido completar la operación. Actualiza el estado antes de repetir un cambio.': 'The operation could not be completed. Refresh the status before repeating a change.',
        'No se ha podido verificar la passkey.': 'The passkey could not be verified.',
        'Passkey inscrita. Tus sesiones y tokens se han revocado. Vuelve al portal para autenticarte de nuevo.': 'Passkey registered. Your sessions and tokens have been revoked. Go back to the portal to sign in again.',
        'Passkey retirada. Vuelve al portal para autenticarte de nuevo.': 'Passkey removed. Go back to the portal to sign in again.',
        'Passkey verificada. Ya puedes gestionar tus credenciales.': 'Passkey verified. You can now manage your credentials.',
        'Vuelve al portal y autentícate de nuevo antes de continuar.': 'Go back to the portal and sign in again before continuing.'
    };

    // True once this person picked a language; only then is the application's default ignored.
    var chosen = false;

    function choose() {
        try {
            var q = new URLSearchParams(location.search).get('lang');
            if (q === 'es' || q === 'en') { chosen = true; localStorage.setItem('lang', q); return q; }
            var saved = localStorage.getItem('lang');
            if (saved === 'es' || saved === 'en') { chosen = true; return saved; }
            var app = sessionStorage.getItem('lang.app');
            if (app === 'es' || app === 'en') return app;
        } catch (e) { /* storage unavailable: use the browser language */ }
        return browserLang();
    }

    function browserLang() {
        return String(navigator.language || '').toLowerCase().indexOf('es') === 0 ? 'es' : 'en';
    }

    var lang = choose();
    var has = function (key) { return Object.prototype.hasOwnProperty.call(EN, key); };
    // Keys ending in a space are prefixes of text built in the scripts ("Caduca en " + time).
    var prefixes = Object.keys(EN).filter(function (k) { return k.length > 1 && k.charAt(k.length - 1) === ' '; });

    function translate(text) {
        var core = text.replace(/\s+/g, ' ').trim();
        if (has(core)) return text.replace(core.length ? text.trim() : text, EN[core]);
        for (var i = 0; i < prefixes.length; i++)
            if (text.indexOf(prefixes[i]) === 0) return EN[prefixes[i]] + text.slice(prefixes[i].length);
        return null;
    }

    window.i18nLang = lang;
    window.t = function (spanish) { return lang === 'en' && has(spanish) ? EN[spanish] : spanish; };

    function node(n) {
        if (n.nodeType === 3) {
            var out = translate(n.nodeValue);
            if (out !== null && out !== n.nodeValue) n.nodeValue = out;
        } else if (n.nodeType === 1 && n.tagName !== 'SCRIPT' && n.tagName !== 'STYLE') {
            ['placeholder', 'aria-label', 'title', 'alt'].forEach(function (a) {
                var v = n.getAttribute(a);
                if (v !== null && has(v)) n.setAttribute(a, EN[v]);
            });
            for (var c = n.firstChild; c; c = c.nextSibling) node(c);
        }
    }

    var toggleButton = null;

    function toggle() {
        var link = document.createElement('button');
        toggleButton = link;
        link.type = 'button';
        link.className = 'link-button lang-toggle';
        link.textContent = lang === 'en' ? 'Español' : 'English';
        link.addEventListener('click', function () {
            try { localStorage.setItem('lang', lang === 'en' ? 'es' : 'en'); } catch (e) { /* ignore */ }
            location.reload();
        });
        var footer = document.querySelector('.footer') || document.querySelector('main') || document.body;
        footer.appendChild(link);
    }

    function applyEnglish() {
        document.documentElement.lang = 'en';
        document.title = window.t(document.title);
        node(document.body);
        new MutationObserver(function (records) {
            records.forEach(function (r) {
                if (r.type === 'characterData') node(r.target);
                r.addedNodes.forEach(node);
            });
        }).observe(document.body, { childList: true, characterData: true, subtree: true });
        if (toggleButton) toggleButton.textContent = 'Español';
    }

    var started = false;

    function start() {
        started = true;
        document.documentElement.lang = lang;
        if (lang === 'en') applyEnglish();
        toggle();
    }

    // The application's default language (from its branding, or none); a person's own choice wins.
    // A different language than the one already shown is applied by reloading once.
    window.i18nDefault = function (value) {
        if (chosen) return false;
        var wanted = value === 'es' || value === 'en' ? value : browserLang();
        try {
            if (value === 'es' || value === 'en') sessionStorage.setItem('lang.app', value);
            else sessionStorage.removeItem('lang.app');
        } catch (e) { return false; }
        if (wanted === lang) return false;
        location.reload();
        return true; // The caller stops: the page comes back in the application's language.
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
