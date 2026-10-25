// CSRF desde cookie "XSRF-TOKEN" (Spring Security CookieCsrfTokenRepository)
    (function () {
        try {
            const m = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
            if (m) {
                document.getElementById('csrfToken').value = decodeURIComponent(m[1]);
            }
        } catch (_) { /* no-op */ }

        const toggle = document.querySelector('.toggle-pass');
        const pwd = document.getElementById('password');
        toggle?.addEventListener('click', () => {
            const isPwd = pwd.type === 'password';
            pwd.type = isPwd ? 'text' : 'password';
            toggle.setAttribute('aria-pressed', String(isPwd));
        });

        const form = document.querySelector('form');
        form?.addEventListener('submit', () => {
            const btn = document.getElementById('submitBtn');
            btn.disabled = true;
            btn.style.filter = 'saturate(.6) brightness(.9)';
        });

        const params = new URLSearchParams(window.location.search);
        const transactionId = params.get('transaction_id');
        const recovery = document.getElementById('recoverLink');
        if (recovery && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(transactionId || ''))
            recovery.href = 'recover.html?transaction_id=' + encodeURIComponent(transactionId);
        if (form && transactionId) {
            const field = document.createElement('input');
            field.type = 'hidden'; field.name = 'transaction_id'; field.value = transactionId;
            form.appendChild(field);
        } else if (form) {
            document.getElementById('submitBtn').disabled = true;
        }
        const container = document.getElementById('serverMessage');
        if (container) {
            let message = '';
            let error = true;
            if (params.has('locked')) {
                message = 'Tu cuenta ha sido bloqueada temporalmente por motivos de seguridad.';
                const contact = params.get('contact');
                if (contact) message += ' Contacta con ' + contact + '.';
            } else if (!transactionId || params.get('error') === 'session') {
                message = 'La solicitud ha caducado o no es válida. Inicia el acceso desde tu aplicación.';
            } else if (params.has('error')) {
                message = 'Usuario o contraseña incorrectos.';
            } else if (params.has('changed')) {
                message = 'Tu contraseña se ha actualizado. Vuelve a iniciar sesión.';
                error = false;
            }
            if (message) {
                const notice = document.createElement('div');
                notice.className = error ? 'alert error' : 'alert success';
                notice.textContent = message;
                container.appendChild(notice);
            }
        }
    })();
