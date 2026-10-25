const passwordBase = new URL("../", document.currentScript.src);
function getQueryParams() {
        return Object.fromEntries(new URLSearchParams(window.location.search));
    }

    function showMessages() {
        const params = getQueryParams();
        const infoMsg = document.getElementById("infoMsg");
        const errorMsg = document.getElementById("errorMsg");

        if (params["expired"] !== undefined) {
            infoMsg.className = "alert";
            infoMsg.textContent = "Tu contraseña ha expirado. Debes establecer una nueva para continuar.";
        }

        if (params["error"] === "bad_old_pwd") {
            errorMsg.style.display = "";
            errorMsg.textContent = "La contraseña actual no es correcta.";
        } else if (params["error"] === "policy") {
            errorMsg.style.display = "";
            errorMsg.textContent = "La nueva contraseña no cumple la política (posible reutilización o complejidad insuficiente).";
        } else if (params["error"] === "session") {
            errorMsg.style.display = "";
            errorMsg.textContent = "Sesión no válida. Vuelve a iniciar sesión.";
        }
    }

    function validateForm() {
        const newPwd = document.getElementById("newPwd").value;
        const confirmPwd = document.getElementById("confirmPwd").value;
        const errorMsg = document.getElementById("errorMsg");
        const pol = window.__pwdPolicy || { minLength: 8, maxLength: 128, requireUpper: false, requireLower: false, requireDigit: false, requireSymbol: false, allowedSymbols: "!@#$%^&*()-_=+[]{};:,.?/\\\\|" };

        errorMsg.textContent = "";
        errorMsg.style.display = "none";

        if (newPwd.length < (pol.minLength || 8)) {
            errorMsg.textContent = "La nueva contraseña debe tener al menos " + (pol.minLength || 8) + " caracteres.";
            errorMsg.style.display = "";
            return false;
        }
        if (pol.maxLength && newPwd.length > pol.maxLength) {
            errorMsg.textContent = "La nueva contraseña no puede exceder " + pol.maxLength + " caracteres.";
            errorMsg.style.display = "";
            return false;
        }
        if (pol.requireUpper && !/[A-Z]/.test(newPwd)) {
            errorMsg.textContent = "La nueva contraseña debe incluir al menos una mayúscula.";
            errorMsg.style.display = "";
            return false;
        }
        if (pol.requireLower && !/[a-z]/.test(newPwd)) {
            errorMsg.textContent = "La nueva contraseña debe incluir al menos una minúscula.";
            errorMsg.style.display = "";
            return false;
        }
        if (pol.requireDigit && !/[0-9]/.test(newPwd)) {
            errorMsg.textContent = "La nueva contraseña debe incluir al menos un número.";
            errorMsg.style.display = "";
            return false;
        }
        if (pol.requireSymbol) {
            const allowed = pol.allowedSymbols || "";
            const hasSymbol = [...newPwd].some(ch => allowed.includes(ch));
            if (!hasSymbol) {
                errorMsg.textContent = "La nueva contraseña debe incluir al menos un símbolo.";
                errorMsg.style.display = "";
                return false;
            }
        }

        if (newPwd !== confirmPwd) {
            errorMsg.textContent = "Las contraseñas nuevas no coinciden.";
            errorMsg.style.display = "";
            return false;
        }

        return true;
    }

    showMessages();

    (function () {
        function ctxPath() {
            return passwordBase.pathname.replace(/\/$/, "");
        }

        function shuffle(arr) {
            for (let i = arr.length - 1; i > 0; i--) {
                const j = randInt(i + 1);
                const t = arr[i];
                arr[i] = arr[j];
                arr[j] = t;
            }
        }

        function randInt(max) {
            const u = new Uint32Array(1);
            crypto.getRandomValues(u);
            return u[0] % max;
        }

        function pick(chars) {
            return chars.charAt(randInt(chars.length));
        }

        function generatePassword(pol) {
            const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            const lower = "abcdefghijklmnopqrstuvwxyz";
            const digits = "0123456789";
            const symbols = pol.allowedSymbols || "!@#$%^&*";

            const required = [];
            if (pol.requireUpper) required.push(pick(upper));
            if (pol.requireLower) required.push(pick(lower));
            if (pol.requireDigit) required.push(pick(digits));
            if (pol.requireSymbol) required.push(pick(symbols));

            let len = Math.max(pol.minLength || 12, 16);
            len = Math.min(len, pol.maxLength || 128);
            len = Math.max(len, required.length);

            const alphabet = (upper + lower + digits + symbols);
            const out = required.slice();
            while (out.length < len) out.push(pick(alphabet));
            shuffle(out);
            return out.join("");
        }

        function renderPolicy(pol) {
            const policyMsg = document.getElementById("policyMsg");
            const parts = [];
            parts.push("Min " + pol.minLength + " caracteres");
            if (pol.requireUpper) parts.push("1 mayúscula");
            if (pol.requireLower) parts.push("1 minúscula");
            if (pol.requireDigit) parts.push("1 número");
            if (pol.requireSymbol) parts.push("1 símbolo");

            policyMsg.style.display = "";
            policyMsg.className = "alert";
            policyMsg.textContent = "Requisitos: " + parts.join(" · ");
        }

        try {
            const m = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
            if (m) {
                document.getElementById('csrfToken').value = decodeURIComponent(m[1]);
            }
        } catch (_) { /* no-op */ }

        fetch(ctxPath() + "/password/policy", { credentials: "same-origin" })
            .then(r => r.ok ? r.json() : null)
            .then(pol => {
                if (!pol) return;
                window.__pwdPolicy = pol;
                renderPolicy(pol);
            })
            .catch(() => { /* no-op */ });

        const genBtn = document.getElementById("genBtn");
        genBtn?.addEventListener("click", () => {
            const pol = window.__pwdPolicy || { minLength: 12, maxLength: 128, requireUpper: true, requireLower: true, requireDigit: true, requireSymbol: true, allowedSymbols: "!@#$%^&*()-_=+[]{};:,.?/\\\\|" };
            const pwd = generatePassword(pol);
            document.getElementById("newPwd").value = pwd;
            document.getElementById("confirmPwd").value = pwd;
        });

        const form = document.getElementById('pwdForm');
        const transactionId = new URLSearchParams(location.search).get('transaction_id');
        if (form && transactionId) {
            const field = document.createElement('input');
            field.type = 'hidden'; field.name = 'transaction_id'; field.value = transactionId;
            form.appendChild(field);
        } else if (form) {
            document.getElementById('submitBtn').disabled = true;
        }
        form?.addEventListener('submit', (e) => {
            if (!validateForm()) {
                e.preventDefault();
                return;
            }
            const btn = document.getElementById('submitBtn');
            btn.disabled = true;
            btn.style.filter = 'saturate(.6) brightness(.9)';
        });
    })();
