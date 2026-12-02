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
        const tx = startParams.get('transaction_id') || '';
        const validTx = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(tx);
        const chooserError = document.getElementById('chooserError');
        const t = (text) => (window.t ? window.t(text) : text);
        const main = document.querySelector('main');
        function showChooser(on) {
            if (chooser) chooser.hidden = !on;
            // While choosing, only the cards show (like Google); the other methods come back with «Usar otra cuenta».
            main?.classList.toggle('choosing', on);
        }
        const passwordOff = () => form?.dataset.passwordOff === 'true';
        function useAccount(name) {
            userField.value = name;
            remember.checked = !!name;
            showChooser(false);
            if (form && !passwordOff()) form.hidden = false;
            if (switchAccount) switchAccount.hidden = !name;
            (name ? pwd : userField)?.focus();
        }
        function csrfHeader() {
            const cookie = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
            return cookie ? decodeURIComponent(cookie[1]) : '';
        }
        function post(path, body) {
            return fetch(path + '?transaction_id=' + encodeURIComponent(tx), {
                method: 'POST',
                credentials: 'same-origin',
                redirect: 'error',
                headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': csrfHeader() },
                body: JSON.stringify(body),
            });
        }
        async function resume(card, button) {
            button.disabled = true;
            if (chooserError) chooserError.hidden = true;
            try {
                const response = await post('login/accounts/continue', { account: card.id });
                if (response.ok) {
                    const { continue: next } = await response.json();
                    if (typeof next === 'string' && next.startsWith('/')) {
                        window.location.assign(next);
                        return;
                    }
                }
                // 409: the session ended or this application asks for the password again.
                useAccount(card.username);
            } catch (_) {
                button.disabled = false;
                if (chooserError) {
                    chooserError.textContent = t('No se ha podido continuar. Inténtalo de nuevo o usa tu contraseña.');
                    chooserError.hidden = false;
                    chooserError.focus();
                }
            }
        }
        async function forgetCard(card, cards) {
            if (card.id) {
                try { await post('login/accounts/forget', { account: card.id }); } catch (_) { /* local list still updated */ }
            }
            saveAccounts(loadAccounts().filter((v) => v !== card.username));
            const rest = cards.filter((c) => c !== card);
            if (rest.length === 1 && !rest[0].signedIn) useAccount(rest[0].username);
            else if (rest.length) {
                renderChooser(rest);
                accountList.querySelector('.account-pick')?.focus();
            } else useAccount('');
        }
        function initialsOf(name) {
            const words = String(name || '').trim().split(/[\s._@-]+/).filter(Boolean);
            return words.slice(0, 2).map((w) => Array.from(w)[0].toLocaleUpperCase()).join('') || '?';
        }
        function renderChooser(cards) {
            accountList.textContent = '';
            cards.forEach((card) => {
                const row = document.createElement('li');
                row.className = card.signedIn ? 'account-card signed-in' : 'account-card';
                const pick = document.createElement('button');
                pick.type = 'button';
                pick.className = 'account-pick';
                const avatar = document.createElement('span');
                avatar.className = 'account-avatar';
                avatar.setAttribute('aria-hidden', 'true');
                avatar.textContent = card.initials || initialsOf(card.name || card.username);
                if (card.photo && card.id) {
                    // Served from this origin and only to the browser that remembers the account.
                    const img = document.createElement('img');
                    img.alt = '';
                    img.src = 'login/accounts/photo?account=' + encodeURIComponent(card.id);
                    img.addEventListener('load', () => avatar.replaceChildren(img));
                }
                const text = document.createElement('span');
                text.className = 'account-text';
                const name = document.createElement('span');
                name.className = 'account-name';
                name.textContent = card.name || card.username;
                const detail = document.createElement('span');
                detail.className = 'account-detail';
                detail.textContent = card.username;
                const status = document.createElement('span');
                status.className = 'account-status';
                status.textContent = t(card.signedIn ? 'Sesión iniciada' : 'Pide la contraseña');
                text.append(name, detail, status);
                pick.append(avatar, text);
                pick.addEventListener('click', () => (card.signedIn ? resume(card, pick) : useAccount(card.username)));
                const forget = document.createElement('button');
                forget.type = 'button';
                forget.className = 'account-forget';
                forget.setAttribute('aria-label', t('Quitar de este navegador') + ': ' + (card.name || card.username));
                forget.title = t('Quitar de este navegador');
                forget.textContent = '×';
                forget.addEventListener('click', () => forgetCard(card, cards));
                row.append(pick, forget);
                accountList.appendChild(row);
            });
        }
        let resumable = true;
        async function serverCards() {
            if (!validTx) return [];
            try {
                const response = await fetch('login/accounts?transaction_id=' + encodeURIComponent(tx), {
                    credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' },
                });
                if (!response.ok) return [];
                const body = await response.json();
                resumable = body.resumable !== false;
                return Array.isArray(body.accounts)
                    ? body.accounts.filter((a) => a && typeof a.id === 'string' && typeof a.username === 'string')
                    : [];
            } catch (_) { return []; }
        }
        const afterFailure = startParams.has('error') || startParams.has('locked') || startParams.has('changed');
        (async () => {
            const local = loadAccounts();
            if (local.length && userField && remember && !userField.value) {
                userField.value = local[0];
                remember.checked = true;
                if (switchAccount) switchAccount.hidden = false;
            }
            if (afterFailure || !validTx || !chooser || !accountList || !form) return;
            // The form waits for the answer so it does not flash before the cards replace it.
            const wasHidden = form.hidden;
            form.hidden = true;
            const remote = await serverCards();
            if (!resumable && remote.length) {
                // The application asks for the password again (step-up): straight to the form,
                // with the most recent account of this browser filled in.
                userField.value = remote[0].username;
                form.hidden = wasHidden || passwordOff();
                if (!form.hidden) pwd?.focus();
                return;
            }
            const known = new Set(remote.map((c) => c.username.toLowerCase()));
            // Names remembered only in this browser (without a session here) still get a card.
            const cards = remote.concat(
                local.filter((n) => !known.has(n.toLowerCase())).map((n) => ({ id: '', name: n, username: n, signedIn: false })),
            ).slice(0, MAX_ACCOUNTS);
            // One name remembered only locally keeps the simple form, already filled in.
            const choose = !passwordOff() && (remote.length > 0 || cards.length > 1);
            if (!choose) {
                form.hidden = wasHidden || passwordOff();
                if (local.length && !form.hidden) pwd?.focus();
                return;
            }
            renderChooser(cards);
            showChooser(true);
            accountList.querySelector('.account-pick')?.focus();
        })();
        otherAccount?.addEventListener('click', () => useAccount(''));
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
