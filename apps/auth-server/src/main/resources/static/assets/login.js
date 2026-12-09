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

        // «Recordar usuario»: solo se guardan nombres en este navegador (hasta 5), nunca la contraseña ni la sesión.
        const REMEMBER_KEY = 'auth.rememberedUsers';
        const LEGACY_KEY = 'auth.rememberedUser';
        const MAX_ACCOUNTS = 5;
        const userField = document.getElementById('username');
        const remember = document.getElementById('rememberUser');
        const form = document.querySelector('form');
        const chooser = document.getElementById('accountChooser');
        const accountList = document.getElementById('accountList');
        const otherAccount = document.getElementById('otherAccount');
        const switchAccount = document.getElementById('switchAccount');
        const startParams = new URLSearchParams(window.location.search);

        function loadAccounts() {
            try {
                const raw = JSON.parse(localStorage.getItem(REMEMBER_KEY) || '[]');
                const list = Array.isArray(raw) ? raw.filter((v) => typeof v === 'string' && v) : [];
                const legacy = localStorage.getItem(LEGACY_KEY);
                if (legacy && !list.includes(legacy)) list.unshift(legacy);
                return list.slice(0, MAX_ACCOUNTS);
            } catch (_) { return []; }
        }
        function saveAccounts(list) {
            try {
                localStorage.removeItem(LEGACY_KEY);
                if (list.length) localStorage.setItem(REMEMBER_KEY, JSON.stringify(list.slice(0, MAX_ACCOUNTS)));
                else localStorage.removeItem(REMEMBER_KEY);
            } catch (_) { /* almacenamiento no disponible */ }
        }
        function useAccount(name) {
            userField.value = name;
            remember.checked = true;
            if (chooser) chooser.hidden = true;
            if (form) form.hidden = false;
            if (switchAccount) switchAccount.hidden = !name;
            (name ? pwd : userField)?.focus();
        }
        function renderChooser(accounts) {
            accountList.textContent = '';
            accounts.forEach((name) => {
                const row = document.createElement('li');
                const pick = document.createElement('button');
                pick.type = 'button';
                pick.className = 'account-pick';
                const avatar = document.createElement('span');
                avatar.className = 'account-avatar';
                avatar.setAttribute('aria-hidden', 'true');
                avatar.textContent = name.charAt(0).toUpperCase();
                const label = document.createElement('span');
                label.textContent = name;
                pick.append(avatar, label);
                pick.addEventListener('click', () => useAccount(name));
                const forget = document.createElement('button');
                forget.type = 'button';
                forget.className = 'account-forget';
                forget.setAttribute('aria-label', 'Olvidar ' + name);
                forget.textContent = '×';
                forget.addEventListener('click', () => {
                    const rest = loadAccounts().filter((v) => v !== name);
                    saveAccounts(rest);
                    if (rest.length > 1) renderChooser(rest);
                    else if (rest.length === 1) useAccount(rest[0]);
                    else useAccount('');
                });
                row.append(pick, forget);
                accountList.appendChild(row);
            });
        }
        const accounts = loadAccounts();
        const afterFailure = startParams.has('error') || startParams.has('locked');
        if (accounts.length > 1 && !afterFailure && chooser && accountList && form) {
            renderChooser(accounts);
            chooser.hidden = false;
            form.hidden = true;
            otherAccount?.addEventListener('click', () => {
                useAccount('');
                remember.checked = false;
            });
        } else if (accounts.length && userField && remember) {
            userField.value = accounts[0];
            remember.checked = true;
            if (switchAccount) switchAccount.hidden = false;
            pwd?.focus();
        }
        switchAccount?.addEventListener('click', () => {
            useAccount('');
            remember.checked = false;
        });

        form?.addEventListener('submit', () => {
            const name = userField?.value.trim();
            if (name) {
                const rest = loadAccounts().filter((v) => v !== name);
                if (remember?.checked) saveAccounts([name, ...rest]);
                else saveAccounts(rest);
            }
            const btn = document.getElementById('submitBtn');
            btn.disabled = true;
            btn.style.filter = 'saturate(.6) brightness(.9)';
        });

        const params = new URLSearchParams(window.location.search);
        const transactionId = params.get('transaction_id');
        const recovery = document.getElementById('recoverLink');
        if (recovery && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(transactionId || ''))
            recovery.href = 'recover.html?transaction_id=' + encodeURIComponent(transactionId);
        const register = document.getElementById('registerLink');
        if (register && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(transactionId || '')) {
            // Offered only when the application of this login has open registration (404 otherwise).
            fetch('register/options?transaction_id=' + encodeURIComponent(transactionId), { credentials: 'same-origin', cache: 'no-store' })
                .then((response) => {
                    if (!response.ok) return;
                    register.href = 'register.html?transaction_id=' + encodeURIComponent(transactionId);
                    register.hidden = false;
                })
                .catch(() => { /* Without the check the link simply stays hidden. */ });
        }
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
                message = params.get('scope') === 'all'
                    ? 'Se han detectado demasiados intentos fallidos en tus aplicaciones. Tu cuenta está bloqueada temporalmente en todas ellas.'
                    : 'Tu cuenta ha sido bloqueada temporalmente por motivos de seguridad.';
                const contact = params.get('contact');
                if (contact) message += ' Contacta con ' + contact + '.';
            } else if (!transactionId || params.get('error') === 'session') {
                message = 'La solicitud ha caducado o no es válida. Inicia el acceso desde tu aplicación.';
            } else if (params.get('error') === 'method') {
                message = 'Esta aplicación no permite entrar con contraseña. Usa uno de los otros métodos.';
            } else if (params.get('error') === 'federated') {
                message = 'No se ha podido entrar con ese proveedor. Usa tu método habitual.';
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
