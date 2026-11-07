// Device authorization page (RFC 8628). Everything dynamic is written with textContent.
(function () {
    const params = new URLSearchParams(window.location.search);
    try {
        const m = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
        if (m) document.querySelectorAll('.csrf').forEach((el) => { el.value = decodeURIComponent(m[1]); });
    } catch (_) { /* The server rejects a missing or invalid CSRF token. */ }

    const show = (id) => { document.getElementById(id).hidden = false; };
    const hide = (id) => { document.getElementById(id).hidden = true; };
    const prefill = params.get('user_code');
    if (prefill && /^[A-Za-z-]{1,16}$/.test(prefill)) document.getElementById('user_code').value = prefill;
    if (params.get('error')) show('error');

    const done = params.get('done');
    if (done === 'approved' || done === 'denied') {
        hide('entry');
        hide('sub');
        show(done);
        return;
    }
    if (params.get('step') === 'confirm') {
        fetch('device/pending', { credentials: 'same-origin', cache: 'no-store' })
            .then((r) => (r.ok ? r.json() : Promise.reject()))
            .then((info) => {
                document.getElementById('client').textContent = String(info.client);
                if (info.app) document.getElementById('app').textContent = ' (' + info.app + ')';
                document.getElementById('scopes').textContent = (info.scopes || []).join(', ');
                document.getElementById('ip').textContent = info.ip || 'desconocida';
                hide('entry');
                hide('sub');
                show('confirm');
            })
            .catch(() => show('error'));
    }
})();
