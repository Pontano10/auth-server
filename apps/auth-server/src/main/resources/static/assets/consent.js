const authBase = new URL('.', document.currentScript.src).pathname.replace(/\/assets\/$/, '');
const transactionId = new URLSearchParams(location.search).get('transaction_id');
const transactionQuery = transactionId ? '?transaction_id=' + encodeURIComponent(transactionId) : '';
document.querySelectorAll('form').forEach(form => {
  form.action = authBase + new URL(form.action).pathname.replace(/^.*\/(consent|mfa)\//, '/$1/');
  if (transactionId) {
    const field = document.createElement('input');
    field.type = 'hidden'; field.name = 'transaction_id'; field.value = transactionId;
    form.appendChild(field);
  }
});
(function () {
        const m = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
        try {
            if (m) document.getElementById('csrfToken').value = decodeURIComponent(m[1]);
        } catch (_) { /* The server rejects a missing or invalid CSRF token. */ }

        const scopesDiv = document.getElementById('scopes');
        const requestedClaimsDiv = document.getElementById('requested-claims');

        fetch(authBase + '/consent/status' + transactionQuery, { credentials: 'same-origin' })
            .then(r => {
                if (!r.ok) throw new Error('No autorizado o sin contexto de consentimiento');
                return r.json();
            })
            .then(data => {
                const frag = document.createDocumentFragment();

                (data.scopes || []).forEach(scope => {
                    const claims = (data.claimsByScope && data.claimsByScope[scope]) || [];
                    const sec = document.createElement('section');
                    sec.style.marginBottom = '16px';

                    const h3 = document.createElement('h3');
                    h3.textContent = scope;
                    sec.appendChild(h3);

                    const ul = document.createElement('ul');
                    ul.style.margin = '0 0 0 18px';
                    ul.style.padding = '0';

                    if (claims.length === 0) {
                        const li = document.createElement('li');
                        li.textContent = '(sin claims especificos)';
                        ul.appendChild(li);
                    } else {
                        claims.forEach(c => {
                            const li = document.createElement('li');
                            li.textContent = c;
                            ul.appendChild(li);
                        });
                    }
                    sec.appendChild(ul);
                    frag.appendChild(sec);
                });

                scopesDiv.replaceChildren();
                if (!data.scopes || data.scopes.length === 0) {
                    const empty = document.createElement('div');
                    empty.className = 'alert';
                    empty.textContent = 'Este cliente no solicita scopes adicionales.';
                    scopesDiv.appendChild(empty);
                } else {
                    scopesDiv.appendChild(frag);
                }

                const claimFrag = document.createDocumentFragment();
                (data.requestedClaims || []).forEach(requested => {
                    const item = document.createElement('div');
                    item.className = 'alert';
                    const destination = requested.destination === 'id_token'
                        ? 'token de identidad'
                        : 'UserInfo';
                    item.textContent = requested.claim + ' → ' + destination
                        + (requested.essential ? ' (imprescindible)' : '');
                    claimFrag.appendChild(item);
                });
                requestedClaimsDiv.replaceChildren();
                if (!data.requestedClaims || data.requestedClaims.length === 0) {
                    const empty = document.createElement('div');
                    empty.className = 'alert';
                    empty.textContent = 'No se solicitan claims adicionales al scope.';
                    requestedClaimsDiv.appendChild(empty);
                } else {
                    requestedClaimsDiv.appendChild(claimFrag);
                }
            })
            .catch(err => {
                scopesDiv.innerHTML = '<div class="alert error">No se pudo cargar la información de consentimiento.</div>';
                console.error(err);
            });
    })();
