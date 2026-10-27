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

        // «Recordar usuario»: solo se guarda el nombre en este navegador, nunca la contraseña ni la sesión.
        const REMEMBER_KEY = 'auth.rememberedUser';
        const userField = document.getElementById('username');
        const remember = document.getElementById('rememberUser');
        try {
            const saved = localStorage.getItem(REMEMBER_KEY);
            if (saved && userField && remember) {
                userField.value = saved;
                remember.checked = true;
                pwd?.focus();
            }
        } catch (_) { /* almacenamiento no disponible */ }

        const form = document.querySelector('form');
        form?.addEventListener('submit', () => {
            try {
                if (remember?.checked && userField?.value.trim()) {
                    localStorage.setItem(REMEMBER_KEY, userField.value.trim());
                } else {
                    localStorage.removeItem(REMEMBER_KEY);
                }
            } catch (_) { /* no-op */ }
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
