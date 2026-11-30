// Multigrupo (P2.22): the person picks the group a client app will work with. Every text is set
// through text nodes; the group names come from the server and are never parsed as HTML.
const authBase = new URL('.', document.currentScript.src).pathname.replace(/\/assets\/$/, '');
const transactionId = new URLSearchParams(location.search).get('transaction_id');
const transactionQuery = transactionId ? '?transaction_id=' + encodeURIComponent(transactionId) : '';
const t = (text) => (typeof window.t === 'function' ? window.t(text) : text);
document.querySelectorAll('form').forEach(form => {
  form.action = authBase + '/group-select/choose';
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

  const box = document.getElementById('groups');
  const proceed = document.getElementById('continue');

  function message(text, error) {
    box.textContent = '';
    const p = document.createElement('p');
    p.className = error ? 'alert error' : 'sub';
    if (error) p.setAttribute('role', 'alert');
    p.textContent = t(text);
    box.appendChild(p);
    // Keyboard and screen reader users land on the reason, not on a page with nothing to do.
    if (error) {
      p.tabIndex = -1;
      p.focus();
    }
  }

  fetch(authBase + '/group-select/options' + transactionQuery, { credentials: 'same-origin' })
    .then(r => {
      if (!r.ok) throw new Error('status ' + r.status);
      return r.json();
    })
    .then(data => {
      const groups = data.groups || [];
      if (groups.length === 0) {
        message('No perteneces a ningún grupo activo. Pide acceso a quien administra la aplicación.', true);
        return;
      }
      box.textContent = '';
      // The code is internal: it is shown only to tell apart two groups with the same name.
      // Names that only look alike (case, spaces, compatibility forms) count as the same.
      const key = g => String(g.name).normalize('NFKC').trim().toLocaleLowerCase();
      const seen = new Map();
      groups.forEach(g => seen.set(key(g), (seen.get(key(g)) || 0) + 1));
      groups.forEach((g, i) => {
        const label = document.createElement('label');
        label.className = 'choice';
        const input = document.createElement('input');
        input.type = 'radio';
        input.name = 'group';
        input.value = g.slug;
        input.required = true;
        input.checked = data.current ? data.current === g.slug : i === 0;
        const name = document.createElement('span');
        name.textContent = g.name;
        label.append(input, ' ', name);
        if (seen.get(key(g)) > 1) {
          const code = document.createElement('span');
          code.className = 'muted small';
          code.textContent = ' (' + g.slug + ')';
          label.append(code);
        }
        box.appendChild(label);
      });
      proceed.disabled = false;
      const first = box.querySelector('input:checked') || box.querySelector('input');
      if (first) first.focus();
    })
    .catch(() => message('No se pudieron cargar tus grupos. Vuelve a iniciar el acceso desde la aplicación.', true));
})();
